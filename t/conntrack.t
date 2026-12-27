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
is_deeply(network_conntrack(), {count => undef, limit => undef}, 'Missing counters return null');
write_counter('count', 0);
write_counter('max', 262144);
is_deeply(network_conntrack(), {count => 0, limit => 262144}, 'Zero count is valid');
write_counter('count', 1234);
is_deeply(network_conntrack(), {count => 1234, limit => 262144}, 'Reads the current values');
write_counter('count', -1);
is_deeply(network_conntrack(), {count => undef, limit => 262144}, 'Rejects negative count independently');
write_counter('count', '12 invalid');
is_deeply(network_conntrack(), {count => undef, limit => 262144}, 'Rejects malformed count');
write_counter('count', 42);
unlink "$tmp/nf_conntrack_max" or die $!;
is_deeply(network_conntrack(), {count => 42, limit => undef}, 'Missing limit does not obscure count');
write_counter('max', 65536);
my $request = encode_json({id => 'ct', method => 'network.conntrack'});
my $monitoring = {'monitoring.read' => 1};
my $status = {'status.read' => 1};
is_deeply(decode_json(handle_request($request, $monitoring, 0, sub {})),
    {id => 'ct', result => {count => 42, limit => 65536}}, 'Monitoring method delivers both values');
is(decode_json(handle_request($request, $status, 0, sub {}))->{error}{code}, 'access_denied',
    'Status-only clients cannot read Conntrack counters');
ok(event_allowed($monitoring, 'network.conntrack') && !event_allowed($status, 'network.conntrack'),
    'Event requires monitoring permission');
is_deeply(event_data('network.conntrack'), {count => 42, limit => 65536}, 'Event data agrees with method');
done_testing();
