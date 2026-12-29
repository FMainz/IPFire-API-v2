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

use strict;
use warnings;
use Test::More;
use File::Temp qw(tempdir);
use JSON::PP qw(decode_json encode_json);
use IPFire::API::Diagnostics qw(network_conntrack);
use IPFire::API::Protocol qw(handle_request event_allowed event_data);

my $tmp = tempdir(CLEANUP => 1);
local $ENV{IPFIRE_API_CONNTRACK_DIRECTORY} = $tmp;
sub write_counter {
    my ($name, $value) = @_;
    open my $f, '>', "$tmp/nf_conntrack_$name" or die $!;
    print {$f} "$value\n";
    close $f or die $!;
}
is_deeply(network_conntrack(), {count => undef, limit => undef, breakdown => undef}, 'Missing counters return null');
write_counter('count', 0);
write_counter('max', 262144);
is_deeply(network_conntrack(), {count => 0, limit => 262144, breakdown => undef}, 'Zero count is valid');
write_counter('count', 1234);
is_deeply(network_conntrack(), {count => 1234, limit => 262144, breakdown => undef}, 'Reads the current values');
write_counter('count', -1);
is_deeply(network_conntrack(), {count => undef, limit => 262144, breakdown => undef}, 'Rejects negative count independently');
write_counter('count', '12 invalid');
is_deeply(network_conntrack(), {count => undef, limit => 262144, breakdown => undef}, 'Rejects malformed count');
write_counter('count', 42);
unlink "$tmp/nf_conntrack_max" or die $!;
is_deeply(network_conntrack(), {count => 42, limit => undef, breakdown => undef}, 'Missing limit does not obscure count');
write_counter('max', 65536);
my $request = encode_json({id => 'ct', method => 'network.conntrack'});
my $monitoring = {'monitoring.read' => 1};
my $status = {'status.read' => 1};
is_deeply(decode_json(handle_request($request, $monitoring, 0, sub {})),
    {id => 'ct', result => {count => 42, limit => 65536, breakdown => undef}}, 'Monitoring method delivers both values');
is(decode_json(handle_request($request, $status, 0, sub {}))->{error}{code}, 'access_denied',
    'Status-only clients cannot read Conntrack counters');
ok(event_allowed($monitoring, 'network.conntrack') && !event_allowed($status, 'network.conntrack'),
    'Event requires monitoring permission');
is_deeply(event_data('network.conntrack'), {count => 42, limit => 65536, breakdown => undef}, 'Event data agrees with method');
my @rows = (
    'ipv4 2 tcp 6 300 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=1234 dport=443 src=198.51.100.1 dst=192.0.2.1 sport=443 dport=1234 [ASSURED] mark=0 use=1',
    'ipv4 2 tcp 6 45 SYN_SENT src=192.0.2.2 dst=198.51.100.2 sport=1235 dport=443 [UNREPLIED] src=198.51.100.2 dst=192.0.2.2 sport=443 dport=1235 mark=0 use=1',
    'ipv6 10 udp 17 20 src=2001:db8::1 dst=2001:db8::2 sport=123 dport=456 [UNREPLIED] src=2001:db8::2 dst=2001:db8::1 sport=456 dport=123 use=2',
    'ipv4 2 tcp 6 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=1234 dport=443 src=198.51.100.1 dst=192.0.2.1 sport=443 dport=1234 [OFFLOAD] use=1',
    'ipv4 2 unknown 50 42 src=192.0.2.3 dst=198.51.100.3 src=198.51.100.3 dst=192.0.2.3 use=1',
    'ipv4 2 unknown 99 42 src=192.0.2.3 dst=198.51.100.3 src=198.51.100.3 dst=192.0.2.3 use=1',
    'ipv4 2 tcp 6 20 src=192.0.2.4 dst=198.51.100.4 src=198.51.100.4 dst=192.0.2.4 use=1',
);
my $expected = {total => 7, by_protocol => {tcp => 4, udp => 1, esp => 1, protocol_99 => 1},
    by_family => {ipv4 => 6, ipv6 => 1}, tcp_states => {ESTABLISHED => 2, SYN_SENT => 1, unknown => 1},
    reply_status => {reply_seen => 5, unreplied => 2}};
sub aggregate {
    my ($input, $limit) = @_;
    open my $reader, '<', \$input or die $!;
    return IPFire::API::Diagnostics::_aggregate_conntrack($reader, $limit // 100);
}
my $input = join("\n", @rows) . "\n";
is_deeply(aggregate($input), $expected, 'IPv4, IPv6, protocol numbers, offload, TCP and reply states aggregated');
is_deeply(aggregate(''), {total=>0, by_protocol=>{}, by_family=>{}, tcp_states=>{}, reply_status=>{}},
    'empty successful table is zero');
is(aggregate($input, 6), undef, 'record limit does not return partial totals');
is(aggregate($input . "garbage\n"), undef, 'malformed row invalidates sample');
is(aggregate(substr($input, 0, -1)), undef, 'unterminated final record rejected');
is(aggregate("ipv4 2 tcp 6 30 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 " . "x" x 4096 . " use=1\n"), undef,
    'oversized row rejected');

my $helper = "$tmp/getconntracktable";
local $ENV{IPFIRE_API_CONNTRACK_TABLE_FILE} = $helper;
sub write_helper {
    my ($body) = @_;
    open my $f, '>', $helper or die $!;
    print {$f} "#!/bin/sh\n", $body;
    close $f or die $!;
    chmod 0700, $helper or die $!;
}
is(IPFire::API::Diagnostics::_conntrack_breakdown(1000), undef, 'missing helper is unavailable');
write_helper("cat <<'EOF'\n" . $input . "EOF\n");
is_deeply(IPFire::API::Diagnostics::_conntrack_breakdown(1000),
    { %$expected, sampled_at => 1000 }, 'only the aggregate and sample timestamp returned');
write_helper("cat <<'EOF'\n" . $input . "EOF\nexit 1\n");
is(IPFire::API::Diagnostics::_conntrack_breakdown(1000), undef, 'failed command does not return partial aggregate');
write_helper("exit 0\n");
is_deeply(IPFire::API::Diagnostics::_conntrack_breakdown(1000),
    {total=>0, by_protocol=>{}, by_family=>{}, tcp_states=>{}, reply_status=>{}, sampled_at=>1000},
    'empty successful helper result distinct from failure');
write_helper("sleep 10\n");
is(IPFire::API::Diagnostics::_conntrack_breakdown(1000), undef, 'timed-out command is unavailable');
done_testing();
