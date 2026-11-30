package IPFire::API::Protocol;

use strict;
use warnings;

use Exporter 'import';
use JSON::PP;

use IPFire::API::Backups qw(backups_list);
use IPFire::API::DHCP qw(dhcp_leases);
use IPFire::API::Diagnostics qw(network_neighbors network_routes certificates_status);
use IPFire::API::NetworkConfig qw(network_dns network_hosts);
use IPFire::API::Pakfire qw(updates_status);
use IPFire::API::Services qw(services_status addons_status);
use IPFire::API::System qw(system_info red_status red_traffic network_interfaces network_traffic network_vlans);

our @EXPORT_OK = qw(handle_request event_data encode_event);

my $json = JSON::PP->new->utf8->allow_nonref->max_depth(16);
# Events available to monitoring clients, including through the wildcard.
my %events = (
    'system.info' => \&system_info,
    'red.status' => \&red_status,
    'red.traffic' => \&red_traffic,
    'network.interfaces' => \&network_interfaces,
    'network.dns' => \&network_dns,
    'network.hosts' => \&network_hosts,
    'network.traffic' => \&network_traffic,
    'network.vlans' => \&network_vlans,
    'network.neighbors' => \&network_neighbors,
    'network.routes' => \&network_routes,
    'certificates.status' => \&certificates_status,
    'backups.list' => \&backups_list,
    'dhcp.leases' => \&dhcp_leases,
    'services.status' => \&services_status,
    'addons.status' => \&addons_status,
    'updates.status' => \&updates_status,
);
my %methods = (
    'system.ping' => ['monitoring', sub { return { pong => JSON::PP::true } }],
    'system.info' => ['monitoring', \&system_info],
    'red.status' => ['monitoring', \&red_status],
    'red.traffic' => ['monitoring', \&red_traffic],
    'network.interfaces' => ['monitoring', \&network_interfaces],
    'network.dns' => ['monitoring', \&network_dns],
    'network.hosts' => ['monitoring', \&network_hosts],
    'network.traffic' => ['monitoring', \&network_traffic],
    'network.vlans' => ['monitoring', \&network_vlans],
    'network.neighbors' => ['monitoring', \&network_neighbors],
    'network.routes' => ['monitoring', \&network_routes],
    'certificates.status' => ['monitoring', \&certificates_status],
    'backups.list' => ['monitoring', \&backups_list],
    'dhcp.leases' => ['monitoring', \&dhcp_leases],
    'services.status' => ['monitoring', \&services_status],
    'addons.status' => ['monitoring', \&addons_status],
    'updates.status' => ['monitoring', \&updates_status],
    'events.subscribe' => ['monitoring', sub { _set_subscription(@_, JSON::PP::true) }, 1],
    'events.unsubscribe' => ['monitoring', sub { _set_subscription(@_, JSON::PP::false) }, 1],
);

sub handle_request {
    my ($message, $role, $rate_limited, $set_subscription) = @_;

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

    return _error($id, 'access_denied', 'Access denied') unless defined $role;
    my $entry = $methods{$method};
    return _error($id, 'method_not_found', 'Unknown method') unless $entry;
    my ($required_role, $handler, $takes_event) = @$entry;
    return _error($id, 'access_denied', 'Access denied') unless $role eq $required_role;
    my $params = $request->{params};
    if ($takes_event) {
        return _error($id, 'invalid_params', "$method requires a supported event parameter")
            unless ref($params) eq 'HASH' && keys(%$params) == 1
            && _is_string($params->{event})
            && ($params->{event} eq '*' || exists $events{$params->{event}});
    } elsif (exists $request->{params} && (ref($params) ne 'HASH' || keys %$params)) {
        return _error($id, 'invalid_params', "$method takes no parameters");
    }

    my $reply = eval {
        my $result = $takes_event ? $handler->($set_subscription, $params->{event}) : $handler->();
        $json->encode({ id => $id, result => $result });
    };
    return $reply if defined $reply;

    warn "API method $method failed\n";
    return _error($id, 'internal_error', 'Internal server error');
}

sub _set_subscription {
    my ($set_subscription, $event, $enabled) = @_;
    my @names = $event eq '*' ? sort keys %events : ($event);
    $set_subscription->($_, $enabled) for @names;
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
