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
use IO::Socket::UNIX;
use Socket qw(SOCK_STREAM);
use JSON::PP qw(encode_json decode_json);
use IPFire::API::OpenVPN qw(openvpn_sample openvpn_view);
use IPFire::API::Diagnostics qw(vpn_openvpn);
use IPFire::API::Protocol qw(handle_request event_allowed event_data);

my $now = 1798724927;
# Core 207 live format with anonymised public endpoint. The odd routing
# line in the captured output isn't a second client.
my $data = <<'EOF';
TITLE	OpenVPN 2.7.9 x86_64-pc-linux-gnu
TIME	2026-12-31 14:48:11	1798724891
HEADER	CLIENT_LIST	Common Name	Real Address	Virtual Address	Virtual IPv6 Address	Bytes Received	Bytes Sent	Connected Since	Connected Since (time_t)	Username	Client ID	Peer ID	Data Channel Cipher
CLIENT_LIST	android-test	udp4:198.51.100.42:40002	10.55.243.2		103669	769970	2026-12-31 14:42:07	1798724527	androidTest	0	0	AES-256-GCM
HEADER	ROUTING_TABLE	Virtual Address	Common Name	Real Address	Last Ref	Last Ref (time_t)
ROUTING_TABLE	10.55.243.2	android-test	udp4:198.51.100.42:40002	2026-12-31 14:45:151798724715
GLOBAL_STATS	dco_enabled	0
END
EOF
sub parse { IPFire::API::OpenVPN::_parse_roadwarrior($_[0], $now) }
my $p = parse($data);
is($p->{status_at},1798724891,'source epoch');
is(scalar @{$p->{sessions}},1,'only client list counts');
is_deeply($p->{sessions}[0], {
    common_name=>'android-test',username=>'androidTest',virtual_ip=>'10.55.243.2',
    virtual_ipv6=>undef,remote_address=>'udp4:198.51.100.42:40002',rx_bytes=>103669,
    tx_bytes=>769970,connected_since=>1798724527,duration_seconds=>364,
    cipher=>'AES-256-GCM',client_id=>0,peer_id=>0
}, 'live client values and direction');
my $empty = $data; $empty =~ s/^CLIENT_LIST[^\n]*\n//m;
is_deeply(parse($empty)->{sessions},[],'complete empty status is valid');
my $bad = $data; $bad =~ s/END\n\z//;
is(parse($bad),undef,'truncated status unknown');
$bad = $data; $bad =~ s/103669/-1/;
is(parse($bad),undef,'invalid byte count unknown');
$bad = $data; $bad =~ s/1798724527/1798729999/;
is(parse($bad),undef,'future connected time unknown');
$bad = $data; $bad =~ s/10\.55\.243\.2/999.55.243.2/;
is(parse($bad),undef,'invalid VPN address unknown');
$bad = $data; $bad =~ s/^HEADER\tCLIENT_LIST.*\n//m;
is(parse($bad),undef,'missing client header unknown');
my $v6 = $data; $v6 =~ s/10\.55\.243\.2\t\t103669/10.55.243.2\t2001:db8::1\t103669/;
is(parse($v6)->{sessions}[0]{virtual_ipv6},'2001:db8::1','IPv6 preserved');
my $dir = tempdir(CLEANUP=>1);
mkdir "$dir/run"; mkdir "$dir/proc"; mkdir "$dir/ovpn"; mkdir "$dir/proc/123";
local $ENV{IPFIRE_API_PID_DIRECTORY} = "$dir/run";
local $ENV{IPFIRE_API_PROC_DIRECTORY} = "$dir/proc";
local $ENV{IPFIRE_API_OPENVPN_DIRECTORY} = "$dir/ovpn";
sub write_file { open my $fh, '>', $_[0] or die $!; print {$fh} $_[1]; close $fh or die $!; }
write_file("$dir/run/openvpn-rw.pid","123\n");
write_file("$dir/proc/123/stat","123 (openvpn) S 1 1 1\n");
write_file("$dir/run/openvpn-rw.log",$data);
write_file("$dir/ovpn/ovpnconfig","1,on,androidTest,android-test,host,x\n2,off,test-off,test,net,x\n3,on,test-down,test,net,x\n");
my $sample=openvpn_sample($now);
my $view=openvpn_view($sample,$now);
ok($view->{roadwarrior}{server_running},'PID and process validated');
is($view->{roadwarrior}{active_sessions},1,'active session counted');
is($view->{net_to_net}[0]{status},'disconnected','enabled tunnel with no process');
is($view->{net_to_net}[1]{status},'disabled','disabled tunnel');
is(openvpn_view($sample,$now+60)->{roadwarrior}{active_sessions},undef,'stale source not returned as current');
is(openvpn_view($sample,$now+91)->{sampled_at},undef,'stale worker cache unknown');
write_file("$dir/run/openvpn-rw.log",$empty);
is(openvpn_view(openvpn_sample($now),$now)->{roadwarrior}{active_sessions},0,'running zero clients');
unlink "$dir/run/openvpn-rw.log";
is(openvpn_view(openvpn_sample($now),$now)->{roadwarrior}{active_sessions},undef,'running but missing status unknown');
unlink "$dir/run/openvpn-rw.pid";
is(openvpn_view(openvpn_sample($now),$now)->{roadwarrior}{active_sessions},0,'stopped server zero sessions');
is(IPFire::API::OpenVPN::_n2n_state("1,CONNECTING,\n2,CONNECTED,SUCCESS\n3,AUTH,\nEND\n"),'connected','renegotiation preserves connected state');
is(IPFire::API::OpenVPN::_n2n_state("1,CONNECTING,\n2,CONNECTED,SUCCESS\n3,RECONNECTING,\nEND\n"),'disconnected','reconnect resets state');
is(IPFire::API::OpenVPN::_n2n_state("1,CONNECTED,SUCCESS\n"),'unknown','partial management response unknown');
is(IPFire::API::OpenVPN::_n2n_state("1,AUTH,\nEND\n"),'unknown','truncated history without decisive state unknown');
is_deeply(IPFire::API::OpenVPN::_n2n_config(''),[],'empty configured tunnel list');
is(IPFire::API::OpenVPN::_n2n_config("1,on,../test,x,net,x\n"),undef,'unsafe tunnel name rejected');
# Exercise the read-only management socket using a local dummy server.
mkdir "$dir/run/openvpn";
my $sockpath="$dir/run/openvpn/test-down-n2n.sock";
my $listen=IO::Socket::UNIX->new(Type=>SOCK_STREAM,Local=>$sockpath,Listen=>1) or die $!;
my $child=fork(); die $! unless defined $child;
if (!$child) {
    alarm 4;
    my $c=$listen->accept() or exit 1;
    my $command=<$c>;
    exit 2 unless $command eq "state all\n";
    print {$c} "1,CONNECTING,\n2,CONNECTED,SUCCESS\nEND\n";
    close $c; exit 0;
}
is(IPFire::API::OpenVPN::_management_state($sockpath,2),'connected','management socket: state all only');
waitpid($child,0);
is($?,0,'dummy observed exactly expected read-only command');
close $listen;
my $req=encode_json({id=>'vpn',method=>'vpn.openvpn'});
my $mon={'monitoring.read'=>1}; my $status={'status.read'=>1};
is_deeply(decode_json(handle_request($req,$mon,0,sub {}))->{result},vpn_openvpn(),'cached method');
is(decode_json(handle_request($req,$status,0,sub {}))->{error}{code},'access_denied','monitoring required');
ok(event_allowed($mon,'vpn.openvpn') && !event_allowed($status,'vpn.openvpn'),'event permission');
is_deeply(event_data('vpn.openvpn'),vpn_openvpn(),'matching event');
done_testing();
