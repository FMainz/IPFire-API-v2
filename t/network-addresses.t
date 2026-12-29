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
use IPFire::API::Red ();
use IPFire::API::Diagnostics ();

my $dir = tempdir(CLEANUP => 1);
local $ENV{IPFIRE_API_IPV4_ROUTE_FILE} = "$dir/routes";
sub write_file {
    my ($path, $value) = @_;
    open my $f, '>', $path or die $!;
    print {$f} "$value\n";
    close $f;
}
sub route {
    my ($device, $address, $metric, $flags, $dest, $mask) = @_;
    my $gateway = sprintf('%08X', unpack('L', pack('C4', split(/\./, $address))));
    return join(' ', $device, $dest // '00000000', $gateway, $flags // '0003',
        0, 0, $metric, $mask // '00000000', 0, 0, 0);
}
sub routes {
    write_file($ENV{IPFIRE_API_IPV4_ROUTE_FILE}, join("\n",
        'Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT', @_));
}
is(IPFire::API::Red::_gateway_ip('ppp0', $dir), undef, 'missing route file unavailable');
routes(route('green0', '192.0.2.1', 0), route('ppp0', '198.51.100.1', 20),
    route('ppp0', '198.51.100.2', 10), route('ppp0', '198.51.100.3', 1, '0203'));
is(IPFire::API::Red::_gateway_ip('ppp0', $dir), '198.51.100.2', 'lowest-metric usable RED default, not another zone or reject route');
routes(route('red0', '192.0.2.1', 100), route('red0', '192.0.2.2', 10, '0002'));
is(IPFire::API::Red::_gateway_ip('red0', $dir), '192.0.2.1', 'Ethernet gateway excludes down route');
is(IPFire::API::Red::_gateway_ip('ppp0', $dir), undef, 'no default on current interface');
routes(route('ppp0', '198.51.100.1', 10), route('ppp0', '198.51.100.2', 10));
is(IPFire::API::Red::_gateway_ip('ppp0', $dir), undef, 'ambiguous equal metric gateways');
routes(route('ppp0', '0.0.0.0', 0, '0001'));
write_file("$dir/remote-ipaddress", '203.0.113.1');
is(IPFire::API::Red::_gateway_ip('ppp0', $dir), '203.0.113.1', 'point-to-point on-link default uses IPFire runtime peer');
write_file("$dir/remote-ipaddress", 'garbage');
is(IPFire::API::Red::_gateway_ip('ppp0', $dir), undef, 'malformed peer rejected');
routes(route('red0', '0.0.0.0', 0, '0001'));
write_file("$dir/remote-ipaddress", '203.0.113.1');
is(IPFire::API::Red::_gateway_ip('red0', $dir), undef, 'Ethernet on-link default does not assume a gateway');

my $ip = "$dir/ip";
write_file($ip, <<'IP');
#!/bin/sh
[ "$*" = '-4 -j address show' ] || exit 1
echo '[{"ifname":"green0","addr_info":[{"family":"inet","local":"192.0.2.1","prefixlen":24},{"family":"inet","local":"198.51.100.1","prefixlen":32},{"family":"inet","local":"invalid","prefixlen":24},{"family":"inet","local":"192.0.2.2","prefixlen":33}]},{"ifname":"red0","addr_info":[]},{"ifname":"orange0"}]'
IP
chmod 0700, $ip;
is_deeply(IPFire::API::Diagnostics::_ipv4_addresses($ip), {
    green0 => [{address => '192.0.2.1', prefix_length => 24}, {address => '198.51.100.1', prefix_length => 32}],
    red0 => [], orange0 => undef
}, 'active addresses, prefix lengths, invalid entries and unknown distinct from empty');
is(IPFire::API::Diagnostics::_ipv4_addresses("$dir/missing"), undef, 'unavailable address command');
write_file($ip, <<'IP');
#!/bin/sh
case "$*" in
    '-4 -j route show table main')
        echo '[{"dst":"default","flags":["onlink","linkdown"]},{"dst":"192.0.2.0/24","flags":[]},{"dst":"198.51.100.0/24"},{"dst":"203.0.113.0/24","flags":"linkdown"},{"dst":"198.18.0.0/15","flags":[null]},{"dst":"10.0.0.0/8","flags":["future_flag"],"nexthops":[{"dev":"green0","flags":["linkdown"]},{"dev":"orange0","flags":[]}]}]' ;;
    '-4 -j route show table 220')
        echo '[{"dst":"10.1.0.0/16","flags":["onlink"]}]' ;;
    *) exit 1 ;;
esac
IP
chmod 0700, $ip;
my $route_rows = IPFire::API::Diagnostics::_routes($ip, 'main');
is_deeply([map { $_->{flags} } @$route_rows],
    [['onlink', 'linkdown'], [], undef, undef, undef, ['future_flag']],
    'route flags preserve known and future values, distinguish empty and unavailable');
is_deeply($route_rows->[5]{nexthops},
    [{dev => 'green0', flags => ['linkdown']}, {dev => 'orange0', flags => []}],
    'multipath next-hop flags remain intact');
is_deeply(IPFire::API::Diagnostics::_routes($ip, '220')->[0]{flags},
    ['onlink'], 'IPsec table also reports flags');
is(IPFire::API::Diagnostics::_routes("$dir/missing", 'main'), undef, 'unavailable routes remain null');
done_testing();
