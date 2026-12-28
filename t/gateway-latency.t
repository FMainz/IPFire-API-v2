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
use JSON::PP qw(encode_json decode_json);
use IPFire::API::Diagnostics qw(network_gateway_latency);
use IPFire::API::Protocol qw(handle_request event_allowed event_data);

my $dir = tempdir(CLEANUP => 1);
local $ENV{IPFIRE_API_RED_DIRECTORY} = $dir;
local $ENV{IPFIRE_API_IPV4_ROUTE_FILE} = "$dir/routes";
local $ENV{IPFIRE_API_GATEWAY_RRD_FILE} = "$dir/gateway.rrd";
local $ENV{IPFIRE_API_RRDTOOL_FILE} = "$dir/rrdtool";
local $ENV{IPFIRE_API_TRACEPATH_TARGET_FILE} = "$dir/target";
local $ENV{IPFIRE_API_TRACEPATH_FILE} = "$dir/tracepath";
my $now = time();
my $gateway = '192.0.2.1';
my $target = '203.0.113.8';
sub write_file {
    my ($path, $value) = @_;
    open my $f, '>', $path or die $!;
    print {$f} "$value\n";
    close $f or die $!;
}
sub rrd {
    my ($stamp, $values) = @_;
    write_file("$dir/gateway.rrd", "latency stddev loss\n\n$stamp: $values");
}
sub sample {
    my ($previous, $mono) = @_;
    return IPFire::API::Diagnostics::_gateway_latency_sample("$dir/ip", $previous, $now, $mono // 0);
}
my $header = 'Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT';
my $hex = sprintf('%08X', unpack('L', pack('C4', split(/\./, $gateway))));
write_file("$dir/routes", "$header\nppp0 00000000 $hex 0003 0 0 0 00000000 0 0 0");
write_file("$dir/active", '');
utime($now - 1000, $now - 1000, "$dir/active");
write_file("$dir/iface", 'ppp0');
write_file("$dir/rrdtool", qq{#!/bin/sh
[ "\$1" = lastupdate ] && [ "\$2" = "$dir/gateway.rrd" ] || exit 1
cat "\$2"});
write_file("$dir/ip", qq{#!/bin/sh
[ "\$*" = '-4 -j route get $target' ] || exit 1
cat "$dir/route.json"});
write_file("$dir/tracepath", qq{#!/bin/sh
[ "\$*" = '-4 -n -m 1 $target' ] || exit 42
echo called >> "$dir/calls"
cat "$dir/trace-output"
exit 1});
chmod 0700, "$dir/rrdtool", "$dir/ip", "$dir/tracepath";
write_file("$dir/route.json", qq{[{"dst":"$target","gateway":"$gateway","dev":"ppp0"}]});
write_file("$dir/trace-output", " 1?: [LOCALHOST]   pmtu 1492\n 1: $gateway 9.322ms\n 1: $gateway 9.097ms\n Too many hops: pmtu 1492");

my ($data, $attempt) = sample();
is($data->{telemetry}, undef, 'older Core without RRD is supported');
is($data->{method}, undef, 'missing data yields unknown latency');
rrd($now - 327, 'U U 100.000000');
($data, $attempt) = sample();
is($data->{telemetry}{loss_percent}, 100, 'actual RRD 100 percent loss retained');
is($data->{telemetry}{latency_ms}, undef, 'unknown RRD latency becomes null');
is($data->{telemetry}{age_seconds}, 327, 'age in seconds accounts for persisted queue');
ok(!$data->{telemetry}{stale}, 'normal batching does not mark sample stale');
ok(!-e "$dir/calls", 'not configured: no active probe');
write_file("$dir/target", "$target");
($data, $attempt) = sample();
is($data->{method}, 'tracepath', 'uses fallback only on total Echo loss');
cmp_ok(abs($data->{latency_ms} - 9.2095), '<', 0.001, 'mean of matching first-hop replies');
is($data->{tracepath}{reply_count}, 2, 'counts observed replies, not a loss fraction');
is($data->{tracepath}{gateway_ip}, $gateway, 'first hop identifies measured gateway');
is($data->{telemetry}{loss_percent}, 100, 'fallback leaves original loss unchanged');
my $first = $attempt;
($data, $attempt) = sample($attempt, 29);
is_deeply($attempt, $first, 'multiple requests and polls share cached measurement');
open my $f, '<', "$dir/calls" or die $!;
my @calls = <$f>;
is(scalar @calls, 1, 'only one actual probe');
close $f;

rrd($now-5, '0.0092 0.0004 20');
($data, $attempt) = sample($attempt, 31);
is($data->{method}, 'telemetry', 'valid partial loss uses telemetry');
is($data->{latency_ms}, 9.2, 'RRD seconds converted to ms');
is($data->{telemetry}{stddev_ms}, 0.4, 'standard deviation converted to ms');
is($data->{tracepath}, undef, 'fallback not selected with working telemetry');
rrd($now-500, 'U U 100');
($data, $attempt) = sample($attempt, 400);
ok($data->{telemetry}{stale}, 'old sample marked stale');
is($data->{method}, undef, 'old total loss cannot trigger probe');
rrd($now-5, 'U U U');
($data, $attempt) = sample($attempt, 401);
is($data->{method}, undef, 'unknown packet loss is not 100 percent loss');
rrd($now-5, 'U U 100');
write_file("$dir/trace-output", " 1: 192.0.2.9 1.0ms\n Too many hops: pmtu 1492");
($data, $attempt) = sample($attempt, 402);
is($data->{method}, undef, 'different responding router rejected');
is($data->{tracepath}{status}, 'unavailable', 'failed fallback explicit');
is($data->{tracepath}{latency_ms}, undef, 'failed fallback unknown not zero');
write_file("$dir/trace-output", " 1: $gateway 8.0ms\n Too many hops: pmtu 1492");
($data, $attempt) = sample($attempt, 403);
is($data->{method}, undef, 'failures also throttled');
($data, $attempt) = sample($attempt, 703);
is($data->{latency_ms}, 8, 'retry after five minutes');
write_file("$dir/route.json", qq{[{"dst":"$target","dev":"green0"}]});
($data, $attempt) = sample($attempt, 1004);
is($data->{method}, undef, 'do not probe target routed through a different zone');
write_file("$dir/target", '-m 99');
($data, $attempt) = sample($attempt, 1400);
is($data->{tracepath}, undef, 'invalid configuration cannot inject arguments');
write_file("$dir/target", "$target");
utime($now - 1, $now - 1, "$dir/active");
($data, $attempt) = sample($attempt, 1700);
is($data->{method}, undef, 'telemetry before current connection not selected');
unlink "$dir/active";
($data, $attempt) = sample($attempt, 2000);
is($data->{gateway_ip}, undef, 'offline: no current gateway');
is($data->{method}, undef, 'offline: no selected latency');
is(IPFire::API::Diagnostics::_parse_gateway_rrd("latency stddev loss\n".($now+1).": 1 1 100", $now), undef, 'future sample rejected');
is(IPFire::API::Diagnostics::_parse_gateway_rrd("other stddev loss\n$now: 1 1 100", $now), undef, 'unexpected RRD schema rejected');
is(IPFire::API::Diagnostics::_parse_tracepath(" 1: $gateway 1.0ms !H", $gateway), undef, 'unreachable is not a successful hop-limit measurement');
my $monitoring = {'monitoring.read' => 1};
my $status = {'status.read' => 1};
my $req = encode_json({id => 'gw', method => 'network.gateway_latency'});
is_deeply(decode_json(handle_request($req, $monitoring, 0, sub {}))->{result}, network_gateway_latency(), 'read method exposes cached diagnostic');
is(decode_json(handle_request($req, $status, 0, sub {}))->{error}{code}, 'access_denied', 'monitoring permission required');
ok(event_allowed($monitoring, 'network.gateway_latency') && !event_allowed($status, 'network.gateway_latency'), 'event permission matches method');
is_deeply(event_data('network.gateway_latency'), network_gateway_latency(), 'event matches method');
done_testing();
