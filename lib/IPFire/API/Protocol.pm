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

package IPFire::API::Protocol;

use strict;
use warnings;

use Exporter 'import';
use JSON::PP;

use IPFire::API::Backups qw(backups_list);
use IPFire::API::DHCP qw(dhcp_leases);
use IPFire::API::Diagnostics qw(network_neighbors network_routes network_conntrack network_gateway_latency network_traffic_volume vpn_openvpn certificates_status);
use IPFire::API::NetworkConfig qw(network_dns network_hosts);
use IPFire::API::Pakfire qw(updates_status);
use IPFire::API::Services qw(services_status addons_status);
use IPFire::API::System qw(system_info red_status red_traffic network_interfaces network_traffic network_vlans);

our @EXPORT_OK = qw(handle_request event_allowed event_data encode_event);

my $json = JSON::PP->new->utf8->allow_nonref->max_depth(16);
# Events use the same permission as the corresponding read method.
my %events = (
    'system.info' => \&system_info,
    'red.status' => \&red_status,
    'red.traffic' => \&red_traffic,
    'network.interfaces' => \&network_interfaces,
    'network.dns' => \&network_dns,
    'network.hosts' => \&network_hosts,
    'network.traffic' => \&network_traffic,
    'network.traffic_volume' => \&network_traffic_volume,
    'vpn.openvpn' => \&vpn_openvpn,
    'network.vlans' => \&network_vlans,
    'network.neighbors' => \&network_neighbors,
    'network.routes' => \&network_routes,
    'network.conntrack' => \&network_conntrack,
    'network.gateway_latency' => \&network_gateway_latency,
    'certificates.status' => \&certificates_status,
    'backups.list' => \&backups_list,
    'dhcp.leases' => \&dhcp_leases,
    'services.status' => \&services_status,
    'addons.status' => \&addons_status,
    'updates.status' => \&updates_status,
);
my %methods = (
    'system.ping' => ['status.read', sub { return { pong => JSON::PP::true } }],
    'system.info' => ['status.read', \&system_info],
    'red.status' => ['monitoring.read', \&red_status],
    'red.traffic' => ['monitoring.read', \&red_traffic],
    'network.interfaces' => ['monitoring.read', \&network_interfaces],
    'network.dns' => ['monitoring.read', \&network_dns],
    'network.hosts' => ['monitoring.read', \&network_hosts],
    'network.traffic' => ['monitoring.read', \&network_traffic],
    'network.traffic_volume' => ['monitoring.read', \&network_traffic_volume],
    'vpn.openvpn' => ['monitoring.read', \&vpn_openvpn],
    'network.vlans' => ['monitoring.read', \&network_vlans],
    'network.neighbors' => ['monitoring.read', \&network_neighbors],
    'network.routes' => ['monitoring.read', \&network_routes],
    'network.conntrack' => ['monitoring.read', \&network_conntrack],
    'network.gateway_latency' => ['monitoring.read', \&network_gateway_latency],
    'certificates.status' => ['monitoring.read', \&certificates_status],
    'backups.list' => ['monitoring.read', \&backups_list],
    'dhcp.leases' => ['monitoring.read', \&dhcp_leases],
    'services.status' => ['monitoring.read', \&services_status],
    'addons.status' => ['monitoring.read', \&addons_status],
    'updates.status' => ['monitoring.read', \&updates_status],
    'events.subscribe' => [undef, sub { _set_subscription(@_, JSON::PP::true) }, 1],
    'events.unsubscribe' => [undef, sub { _set_subscription(@_, JSON::PP::false) }, 1],
);

sub event_allowed {
    my ($permissions, $name) = @_;
    return defined($permissions) && exists $events{$name} && $permissions->{$methods{$name}[0]};
}

sub handle_request {
    my ($message, $permissions, $rate_limited, $set_subscription) = @_;

    my $request = eval { $json->decode($message) };
    return _error(undef, 'invalid_json', 'Invalid JSON') if $@;

    return _error(undef, 'invalid_request', 'Request must be an object')
        unless ref $request eq 'HASH';

    my $id = $request->{id};
    return _error(undef, 'invalid_request', 'id must be a string of 1 to 128 characters')
        unless _is_string($id) && length($id) >= 1 && length($id) <= 128;

    return _error($id, 'rate_limited', 'Too many requests. Retry later.') if $rate_limited;

    my $method = $request->{method};
    return _error($id, 'invalid_request', 'method must be a nonempty string')
        unless _is_string($method) && length($method);

    return _error($id, 'access_denied', 'Access denied') unless defined $permissions;
    my $entry = $methods{$method};
    return _error($id, 'method_not_found', 'Unknown method') unless $entry;
    my ($required_permission, $handler, $takes_event) = @$entry;
    return _error($id, 'access_denied', 'Access denied') if defined($required_permission) && !$permissions->{$required_permission};
    my $params = $request->{params};
    my @events;
    if ($takes_event) {
        return _error($id, 'invalid_params', "$method requires a supported event parameter")
            unless ref($params) eq 'HASH' && keys(%$params) == 1
            && _is_string($params->{event})
            && ($params->{event} eq '*' || exists $events{$params->{event}});
        my $event = $params->{event};
        my @requested = $event eq '*' ? sort keys %events : ($event);
        @events = grep { event_allowed($permissions, $_) } @requested;
        return _error($id, 'access_denied', 'Access denied') unless @events;
    } elsif (exists $request->{params} && (ref($params) ne 'HASH' || keys %$params)) {
        return _error($id, 'invalid_params', "$method takes no parameters");
    }

    my $reply = eval {
        my $result = $takes_event ? $handler->($set_subscription, $params->{event}, \@events) : $handler->();
        $json->encode({ id => $id, result => $result });
    };
    return $reply if defined $reply;

    warn "API method $method failed\n";
    return _error($id, 'internal_error', 'Internal server error');
}

sub _set_subscription {
    my ($set_subscription, $event, $names, $enabled) = @_;
    $set_subscription->($_, $enabled) for @$names;
    return { event => $event, subscribed => $enabled };
}

sub event_data {
    return $events{$_[0]}->();
}

sub encode_event {
    my ($name, $data) = @_;
    return $json->encode({ event => $name, data => $data });
}

sub _is_string {
    my ($value) = @_;

    return defined($value) && !ref($value) && $json->encode($value) =~ /\A"/;
}

sub _error {
    my ($id, $code, $message) = @_;

    return $json->encode({ id => $id, error => { code => $code, message => $message } });
}

1;
