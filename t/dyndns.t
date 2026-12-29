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
use IPFire::API::Red qw(red_status);
use IPFire::API::Protocol qw(handle_request event_allowed event_data);

my $dir = tempdir(CLEANUP => 1);
local $ENV{IPFIRE_API_DDNS_FILE} = "$dir/ddns.config";
local $ENV{IPFIRE_API_RED_DIRECTORY} = $dir;
local $ENV{IPFIRE_API_PPP_SETTINGS_FILE} = "$dir/missing-profile";
sub write_config {
    open my $f, '>', $ENV{IPFIRE_API_DDNS_FILE} or die $!;
    print {$f} join("\n", @_);
    close $f or die $!;
}
is(red_status()->{dyndns_names}, undef, 'unavailable config is null');
write_config('');
is_deeply(red_status()->{dyndns_names}, [], 'empty config is an empty array');
write_config(
    'provider.test,host,example.test,off,off,secretuser,secretpass,on,',
    'provider.test,Other,example.test,off,off,token,secrettoken,on,',
    'provider.test,HOST,EXAMPLE.TEST,off,off,login,password,on,',
    'provider.test,inactive,example.test,off,off,login,password,off,',
    'provider.test,*,wildcard.example,off,off,login,password,on,',
    'namecheap.com,@,apex.example,off,off,login,password,on,',
    'provider.test,old,example.test,off,off,login,password,on',
    'provider.test,invalid host,example.test,off,off,login,password,on,',
    'provider.test,host,bad..example,off,off,login,password,on,',
    'provider.test,host,invalid.example,off,off,login,password,unknown,',
    'provider.test,host,extra.example,off,off,login,password,on,,extra',
    'provider.test,@,bad.example,off,off,login,password,on,',
    'provider.test,bad.example,,off,off,login,password',
    '# comment,host,example.test,off,off,login,password,on,',
);
my $expected = ['*.wildcard.example','apex.example','host.example.test','old.example.test','other.example.test'];
is_deeply(red_status()->{dyndns_names}, $expected, 'active names only, validated, sorted and deduplicated; apex and wildcard supported');
is(red_status()->{status}, 'disconnected', 'configured names available when RED is disconnected');
my $monitoring = {'monitoring.read' => 1};
my $status = {'status.read' => 1};
my $req = encode_json({id => 'names', method => 'red.status'});
my $reply = handle_request($req, $monitoring, 0, sub {});
is_deeply(decode_json($reply)->{result}{dyndns_names}, $expected, 'names available over the monitoring method');
unlike($reply, qr/secretuser|secretpass|secrettoken|password|provider\.test/, 'credentials and provider data never published');
is_deeply(event_data('red.status')->{dyndns_names}, $expected, 'event contains the same names');
is(decode_json(handle_request($req, $status, 0, sub {}))->{error}{code}, 'access_denied', 'basic status cannot read configured names');
ok(event_allowed($monitoring, 'red.status') && !event_allowed($status, 'red.status'), 'event permissions preserved');
write_config('provider.test,inactive,example.test,off,off,login,password,off,');
is_deeply(red_status()->{dyndns_names}, [], 'disabled entries alone produce empty array');
# Core Update 208's ddns.cgi retains enabled at index 7 and adds an
# optional nsupdate server at index 8. Wildcard and Namecheap apex names
# are stored as "*" and "@" in the host field, respectively.
write_config(
    'nsupdate,host,example.test,off,off,tsig-key,tsig-secret,on,dns-server.example.test',
    'nsupdate,*,wildcard.example,off,off,tsig-key,tsig-secret,on,dns-server.example.test',
    'namecheap.com,@,apex.example,off,off,login,password,on,',
    'nsupdate,default,example.test,off,off,tsig-key,tsig-secret,on,',
    'nsupdate,disabled,example.test,off,off,tsig-key,tsig-secret,off,dns-server.example.test',
    'provider.test,legacy,example.test,off,off,login,password,on',
);
my $core208_expected = ['*.wildcard.example', 'apex.example', 'default.example.test',
    'host.example.test', 'legacy.example.test'];
is_deeply(red_status()->{dyndns_names}, $core208_expected,
    'Core 208 server field, wildcard, apex, disabled entry and legacy format coexist');
my $core208_reply = handle_request($req, $monitoring, 0, sub {});
is_deeply(decode_json($core208_reply)->{result}{dyndns_names}, $core208_expected,
    'Core 208 names also returned through the API method');
unlike($core208_reply, qr/dns-server\.example\.test|tsig-key|tsig-secret|password|nsupdate/,
    'Core 208 update server, provider and credentials never published');
is_deeply(event_data('red.status')->{dyndns_names}, $core208_expected,
    'Core 208 names also returned through event data');
done_testing();
