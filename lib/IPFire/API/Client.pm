#############################################################################
# IPFire API v2 - An API for the IPFire firewall                            #
# Copyright (C) 2026 FMainz                                                 #
#                                                                           #
# SPDX-License-Identifier: GPL-3.0-only                                     #
#                                                                           #
# This program is free software: you can redistribute it and/or modify      #
# it under the terms of the GNU General Public License, version 3,          #
# as published by the Free Software Foundation.                             #
#                                                                           #
# This program is distributed in the hope that it will be useful,           #
# but WITHOUT ANY WARRANTY; without even the implied warranty of            #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the              #
# GNU General Public License for more details.                              #
#                                                                           #
# You should have received a copy of the GNU General Public License         #
# along with this program. If not, see <https://www.gnu.org/licenses/>.     #
#############################################################################

package IPFire::API::Client;

use strict;
use warnings;

use Errno qw(EINTR);
use IO::Socket::SSL qw($SSL_ERROR SSL_WANT_READ SSL_WANT_WRITE);
use JSON::PP ();
use List::Util qw(min);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);

use IPFire::API::Logger;
use IPFire::API::Protocol qw(handle_request event_allowed event_data encode_event);
use IPFire::API::WebSocket qw(consume_upgrade consume_frame text_frame);

use constant HANDSHAKE_TIMEOUT => 5;
use constant UPGRADE_TIMEOUT => 5;
use constant FRAME_TIMEOUT => 30;
use constant WRITE_TIMEOUT => 5;
use constant READ_SIZE => 8192;
use constant EVENT_INTERVAL => 5;
use constant SLOW_EVENT_INTERVAL => 60;
my %slow_events = map { $_ => 1 } qw(system.info network.interfaces dhcp.leases network.gateway_latency network.traffic_volume);
my %change_events = map { $_ => 1 } qw(
    red.status services.status addons.status updates.status network.dns network.hosts
    network.vlans network.neighbors network.routes certificates.status backups.list vpn.openvpn
);
my $event_json = JSON::PP->new->canonical;

sub new {
    my ($class, $socket, $auth, $request_limit, $logger, $peer) = @_;

    return bless {
        socket => $socket,
        auth => $auth,
        request_limit => $request_limit,
        logger => $logger // IPFire::API::Logger->new(),
        peer => $peer // 'unknown',
        operation => 'handshake',
        wait => 'read',
        deadline => clock_gettime(CLOCK_MONOTONIC) + HANDSHAKE_TIMEOUT,
        upgraded => 0,
        input => '',
        output => '',
        offset => 0,
        close_after_write => 0,
        message => {},
        subscriptions => {},
    }, $class;
}

sub deadline {
    my ($self) = @_;
    return if keys(%{$self->{subscriptions}}) && $self->{operation} eq 'read'
        && $self->{wait} eq 'read' && !length($self->{input}) && !keys(%{$self->{message}});
    return $self->{deadline};
}
sub socket { return $_[0]->{socket}; }
sub waits_for_write { return $_[0]->{wait} eq 'write'; }

sub event_deadline {
    my ($self) = @_;
    return min(map { $_->{next_check} } values %{$self->{subscriptions}})
        if $self->{operation} eq 'read' && $self->{wait} eq 'read'
        && !length($self->{input}) && !keys(%{$self->{message}});
    return;
}

sub queue_event {
    my ($self, $now) = @_;
    my $permissions = $self->{auth}->permissions_for($self->{identity});
    for my $name (sort keys %{$self->{subscriptions}}) {
        if (!event_allowed($permissions, $name)) {
            delete $self->{subscriptions}{$name};
            next;
        }
        my $subscription = $self->{subscriptions}{$name};
        next if $subscription->{next_check} > $now;
        my $interval = $slow_events{$name} ? SLOW_EVENT_INTERVAL : EVENT_INTERVAL;
        $subscription->{next_check} = $now + $interval;
        my $data = eval { event_data($name) };
        if (!defined $data) {
            $self->{logger}->warn("Could not read data for $name event");
            next;
        }
        if ($change_events{$name}) {
            my $state = $name eq 'red.status'
                ? join("\0", (map { $data->{$_} // '' } qw(status connected_since profile external_ip external_hostname wan_device gateway_ip)),
                    $event_json->encode([$data->{dyndns_names}]))
                : $event_json->encode($data);
            next if $state eq ($subscription->{last_state} // '');
            $subscription->{last_state} = $state;
        }
        $self->{output} = text_frame(encode_event($name, $data));
        $self->{operation} = $self->{wait} = 'write';
        $self->{deadline} = $now + WRITE_TIMEOUT;
        return;
    }
    $self->{deadline} = $now + FRAME_TIMEOUT unless keys %{$self->{subscriptions}};
}

sub has_pending_input {
    my ($self) = @_;

    return $self->{operation} eq 'read' && !$self->waits_for_write()
        && $self->{socket}->pending();
}

sub close {
    my ($self, $expired, $reason) = @_;

    my $socket = $self->{socket};
    my $peer = $self->{peer};
    if ($expired && $self->{operation} eq 'handshake') {
        $self->{logger}->warn("TLS handshake failed: timed out (peer=$peer)");
    } elsif (delete $self->{connected}) {
        $reason //= $expired ? 'timeout' : 'connection ended';
        $self->{logger}->info(
            "WebSocket client disconnected: client=$self->{identity}{name} peer=$peer reason=$reason"
        );
    } elsif ($expired && !$self->{close_after_write}) {
        $self->{logger}->warn("WebSocket upgrade timed out: peer=$peer");
    }
    return unless defined fileno($socket);
    return if $self->{operation} ne 'handshake' && $socket->close();
    $socket->close(SSL_no_shutdown => 1) if defined fileno($socket);
}

sub advance {
    my ($self) = @_;

    my $socket = $self->{socket};
    if ($self->{operation} eq 'handshake') {
        # The handshake state belongs to this socket, independently of the listener.
        if (!$socket->accept_SSL()) {
            return 1 if $self->_retry();
            $self->{logger}->warn("TLS handshake failed (peer=$self->{peer})");
            return;
        }
        $self->{operation} = $self->{wait} = 'read';
        $self->{deadline} = clock_gettime(CLOCK_MONOTONIC) + UPGRADE_TIMEOUT;
        return 1;
    }

    if ($self->{operation} eq 'write') {
        my $count = $socket->syswrite($self->{output}, length($self->{output}) - $self->{offset}, $self->{offset});
        return $self->_retry() unless defined $count;
        return unless $count;
        $self->{offset} += $count;
        $self->{wait} = 'write';
        return 1 if $self->{offset} < length($self->{output});
        return if $self->{close_after_write};

        if ($self->{upgraded} && !$self->{connected}) {
            $self->{connected} = 1;
            $self->{logger}->info("WebSocket client connected: client=$self->{identity}{name} peer=$self->{peer}");
        }
        $self->{output} = '';
        $self->{offset} = 0;
        $self->{operation} = $self->{wait} = 'read';
        $self->{deadline} = clock_gettime(CLOCK_MONOTONIC) + FRAME_TIMEOUT;
        $self->_handle_input();
        return 1;
    }

    my $count = $socket->sysread(my $chunk, READ_SIZE);
    return $self->_retry() unless defined $count;
    return unless $count;
    $self->{wait} = 'read';
    $self->{deadline} = clock_gettime(CLOCK_MONOTONIC) + FRAME_TIMEOUT if !length($self->{input})
        && !keys(%{$self->{message}}) && keys(%{$self->{subscriptions}});
    $self->{input} .= $chunk;
    $self->_handle_input();
    return 1;
}

sub _retry {
    my ($self) = @_;

    return 1 if $! == EINTR;
    return unless defined $SSL_ERROR;
    if ($SSL_ERROR == SSL_WANT_READ) {
        $self->{wait} = 'read';
    } elsif ($SSL_ERROR == SSL_WANT_WRITE) {
        $self->{wait} = 'write';
    } else {
        return;
    }
    return 1;
}

sub _handle_input {
    my ($self) = @_;

    my $input = \$self->{input};
    my ($reply, $close);
    if (!$self->{upgraded}) {
        ($reply, $close) = consume_upgrade($input, sub {
            $self->{identity} = $self->{auth}->authenticate($_[0]);
        });
        return unless defined $reply;
        if ($close) {
            my ($status) = $reply =~ /\AHTTP\/1\.1 ([0-9]{3}) /;
            $status //= 'unknown';
            my $reason = $status eq '401' ? 'authentication failed' : 'invalid upgrade request';
            $self->{logger}->warn("WebSocket upgrade rejected: peer=$self->{peer} status=$status reason=$reason");
        }
        $self->{upgraded} = !$close;
    } else {
        while (1) {
            ($reply, $close) = consume_frame($input, $self->{message}, sub {
                my $permissions = $self->{auth}->permissions_for($self->{identity});
                my $rate_limited = defined($permissions) && !$self->{request_limit}->allow($self->{identity}{digest});
                return handle_request($_[0], $permissions, $rate_limited, sub {
                    my ($name, $enabled) = @_;
                    if ($enabled) {
                        $self->{subscriptions}{$name} //= {
                            next_check => clock_gettime(CLOCK_MONOTONIC),
                        };
                    } else {
                        delete $self->{subscriptions}{$name};
                    }
                });
            });
            return unless defined $reply;
            if (length($reply)) {
                $self->{deadline} = clock_gettime(CLOCK_MONOTONIC) + WRITE_TIMEOUT;
                last;
            }
            $self->{deadline} = clock_gettime(CLOCK_MONOTONIC) + FRAME_TIMEOUT;
        }
    }

    $self->{output} = $reply;
    $self->{close_after_write} = $close;
    $self->{operation} = $self->{wait} = 'write';
}

1;
