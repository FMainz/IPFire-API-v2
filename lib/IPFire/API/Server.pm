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

package IPFire::API::Server;

use strict;
use warnings;

use Errno qw(EAGAIN ECONNABORTED EINTR EWOULDBLOCK);
use IO::Select;
use IO::Socket::SSL;
use Socket qw(getnameinfo NI_NUMERICHOST NI_NUMERICSERV);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);

use IPFire::API::Auth;
use IPFire::API::Client;
use IPFire::API::Config qw(get_config);
use IPFire::API::Diagnostics qw(poll_diagnostics stop_diagnostics);
use IPFire::API::Logger;
use IPFire::API::NetworkPolicy;
use IPFire::API::NetworkSettings qw(client_network_presets listeners_for_zones load_network_settings);
use IPFire::API::Red qw(poll_red_hostname stop_red_hostname);
use IPFire::API::RequestLimit;
use IPFire::API::Services qw(poll_addons stop_addons);
use IPFire::API::Smart qw(poll_smart stop_smart);

use constant MAX_CLIENTS => 32;

sub new {
    my ($class) = @_;

    return bless { config => get_config() }, $class;
}

sub _configured_endpoints {
    my ($config) = @_;
    my $settings = load_network_settings($config->{network_settings_file});
    return $settings->{network_zones} && !defined($config->{host}) && !defined($config->{allowed_networks})
        ? listeners_for_zones($settings->{network_zones}, client_network_presets($config->{ethernet_settings_file}))
        : [{
            host => $config->{host} // $settings->{host} // '127.0.0.1',
            allowed_networks => $config->{allowed_networks} // $settings->{allowed_networks},
        }];
}

sub _endpoint_key {
    my ($endpoints) = @_;
    return join "\0", map { ($_->{host}, $_->{allowed_networks} // '') } @$endpoints;
}

sub _open_listeners {
    my ($config, $endpoints, $current) = @_;
    my %sockets = map { $_->{host} => $_->{socket} } @$current;
    my $port = @$current ? $current->[0]{socket}->sockport() : $config->{port};
    my @listeners;
    for my $endpoint (@$endpoints) {
        my $host = $endpoint->{host};
        my $policy = IPFire::API::NetworkPolicy->new($host, $endpoint->{allowed_networks});
        my $server = $sockets{$host};
        if (!$server) {
            $server = IO::Socket::SSL->new(
                LocalAddr          => $host,
                LocalPort          => $port,
                Listen             => 10,
                ReuseAddr          => 1,
                SSL_server         => 1,
                SSL_startHandshake => 0,
                SSL_version        => 'SSLv23:!SSLv2:!SSLv3:!TLSv1:!TLSv1_1',
                SSL_cert_file      => $config->{cert_file},
                SSL_key_file       => $config->{key_file},
            ) or die "TLS server error on $host: " . IO::Socket::SSL::errstr() . "\n";
            defined $server->blocking(0) or die "Cannot make the listener non-blocking: $!\n";
            $port ||= $server->sockport();
        }
        push @listeners, { host => $host, socket => $server, policy => $policy };
    }
    return \@listeners;
}

sub _announce_listeners {
    my ($logger, $listeners) = @_;
    for my $listener (@$listeners) {
        my $server = $listener->{socket};
        $logger->info("IPFire API v2 listening on " . $server->sockhost() . ':' . $server->sockport());
    }
}

sub start {
    my ($self) = @_;

    my $config = $self->{config};
    my $endpoints = _configured_endpoints($config);
    my $endpoint_key = _endpoint_key($endpoints);
    my $follow_settings = !defined($config->{host}) && !defined($config->{allowed_networks});
    pipe(my $signal_reader, my $signal_writer) or die "Cannot create signal pipe: $!\n";
    defined $signal_writer->blocking(0) or die "Cannot make the signal pipe non-blocking: $!\n";
    my $stopping = 0;
    my $reopen_requested = 0;
    my $wake_server = sub {
        local $!;
        # Wake select even if the signal arrived just before the call.
        while (!defined syswrite($signal_writer, "\n")) {
            last unless $! == EINTR;
        }
    };
    my $request_shutdown = sub {
        return if $stopping;
        $stopping = 1;
        $wake_server->();
    };
    local $SIG{INT} = $request_shutdown;
    local $SIG{TERM} = $request_shutdown;
    local $SIG{HUP} = sub {
        return if $reopen_requested;
        $reopen_requested = 1;
        $wake_server->();
    };
    local $SIG{PIPE} = 'IGNORE';

    my $logger = IPFire::API::Logger->new(file => $config->{log_file}, level => $config->{log_level});
    my $auth = IPFire::API::Auth->new($config->{client_dir});
    my $request_limit = IPFire::API::RequestLimit->new();
    my $listeners = _open_listeners($config, $endpoints, []);
    _announce_listeners($logger, $listeners);

    my %clients;
    my $signal_fd = fileno($signal_reader);
    my $next_reload = $follow_settings ? clock_gettime(CLOCK_MONOTONIC) + 1 : undef;
    my $reload_error = '';
    while (!$stopping) {
        if ($reopen_requested) {
            $reopen_requested = 0;
            if ($logger->reopen()) {
                $logger->info('IPFire API v2 log reopened') if defined $config->{log_file};
            } else {
                $logger->warn('Cannot reopen API log file; continuing with the previous log');
            }
        }
        my $now = clock_gettime(CLOCK_MONOTONIC);
        my $smart_deadline = poll_smart($now);
        my $red_deadline = poll_red_hostname($now);
        my $addon_deadline = poll_addons($now);
        my $diagnostics_deadline = poll_diagnostics($now);
        if (defined($next_reload) && $now >= $next_reload) {
            my $replacement;
            my $new_key;
            my $ok = eval {
                my $new_endpoints = _configured_endpoints($config);
                $new_key = _endpoint_key($new_endpoints);
                $replacement = _open_listeners($config, $new_endpoints, $listeners)
                    if $new_key ne $endpoint_key;
                1;
            };
            my $error = $ok ? '' : $@;
            if (length($error) && $error ne $reload_error) {
                my $message = $error;
                chomp $message;
                $logger->warn("Cannot apply API network settings: $message");
            }
            $reload_error = $error;
            if ($replacement) {
                my %retained = map { $_->{host} => 1 } @$replacement;
                for my $listener (@$listeners) {
                    $listener->{socket}->close() unless $retained{$listener->{host}};
                }
                $_->close(0, 'network settings changed') for values %clients;
                %clients = ();
                $listeners = $replacement;
                $endpoint_key = $new_key;
                $logger->info('IPFire API v2 network settings applied');
                _announce_listeners($logger, $listeners);
            }
            $next_reload = clock_gettime(CLOCK_MONOTONIC) + 1;
        }

        my $read = IO::Select->new($signal_reader, map { $_->{socket} } @$listeners);
        my $write = IO::Select->new();
        my %ready;
        my $deadline = $next_reload;
        $deadline = $smart_deadline if !defined($deadline) || $smart_deadline < $deadline;
        $deadline = $red_deadline if defined($red_deadline) && $red_deadline < $deadline;
        $deadline = $addon_deadline if $addon_deadline < $deadline;
        $deadline = $diagnostics_deadline if $diagnostics_deadline < $deadline;
        for my $fd (keys %clients) {
            my $client = $clients{$fd};
            my $client_deadline = $client->deadline();
            if (defined($client_deadline) && $client_deadline <= $now) {
                delete $clients{$fd};
                $client->close(1);
                next;
            }
            my $event_deadline = $client->event_deadline();
            if (defined($event_deadline) && $event_deadline <= $now && !$client->has_pending_input()) {
                $client->queue_event($now);
                $event_deadline = $client->event_deadline();
            }
            if (defined($event_deadline) && (!defined($deadline) || $event_deadline < $deadline)) {
                $deadline = $event_deadline;
            }
            $client_deadline = $client->deadline();
            if (defined($client_deadline) && (!defined($deadline) || $client_deadline < $deadline)) {
                $deadline = $client_deadline;
            }
            if ($client->waits_for_write()) {
                $write->add($client->socket());
            } else {
                $read->add($client->socket());
                $ready{$fd} = 1 if $client->has_pending_input();
            }
        }

        my $timeout = defined($deadline) ? $deadline - clock_gettime(CLOCK_MONOTONIC) : undef;
        $timeout = 0 if %ready || (defined($timeout) && $timeout < 0);
        local $! = 0;
        my ($readable, $writable) = IO::Select->select($read, $write, undef, $timeout);
        die "Socket select error: $!\n" if !defined($readable) && $! && $! != EINTR;
        $ready{fileno($_)} = 1 for @{$readable // []}, @{$writable // []};
        last if $stopping;
        sysread($signal_reader, my $signals, 4096) if delete $ready{$signal_fd};
        next if $reopen_requested;

        for my $listener (@$listeners) {
            my $server = $listener->{socket};
            next unless delete $ready{fileno($server)};
            my $socket = $server->accept();
            if (!$socket) {
                die "TCP accept error: $!\n"
                    unless $! == EINTR || $! == ECONNABORTED || $! == EAGAIN || $! == EWOULDBLOCK;
                next;
            }

            my $address = getpeername($socket);
            my ($error, $host, $port) = defined($address)
                ? getnameinfo($address, NI_NUMERICHOST | NI_NUMERICSERV) : (1);
            my $peer = $error ? 'unknown' : "$host:$port";
            my $reason;
            if (keys(%clients) >= MAX_CLIENTS) {
                $reason = 'client limit reached';
            } elsif (!$listener->{policy}->allows_peer($address)) {
                $reason = 'network policy';
            } elsif (!defined($socket->blocking(0))) {
                $reason = 'socket setup failed';
            }
            if (defined $reason) {
                $logger->warn("TCP connection rejected: peer=$peer listener=$listener->{host} reason=$reason");
                $socket->close(SSL_no_shutdown => 1);
            } else {
                $clients{fileno($socket)} = IPFire::API::Client->new($socket, $auth, $request_limit, $logger, $peer);
            }
        }

        for my $fd (keys %ready) {
            last if $stopping;
            my $client = $clients{$fd};
            my $client_deadline = $client->deadline();
            my $expired = defined($client_deadline) && $client_deadline <= clock_gettime(CLOCK_MONOTONIC);
            my $alive;
            my $reason;
            unless ($expired) {
                my $handled = eval {
                    $alive = $client->advance();
                    1;
                };
                unless ($handled) {
                    $reason = 'internal error';
                    $logger->error('Unexpected error while handling a client connection');
                }
            }
            next if $alive;

            delete $clients{$fd};
            $client->close($expired, $reason);
        }
    }

    stop_red_hostname();
    stop_addons();
    stop_diagnostics();
    stop_smart();
    $_->{socket}->close() for @$listeners;
    $_->close(0, 'daemon shutdown') for values %clients;
    $logger->info('IPFire API v2 stopped');
}

1;
