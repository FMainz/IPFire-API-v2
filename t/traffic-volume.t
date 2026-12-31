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
use POSIX qw(tzset strftime);
use Time::Local qw(timelocal timegm);
use JSON::PP qw(encode_json decode_json);
use File::Temp qw(tempdir);
use IPFire::API::Diagnostics qw(network_traffic_volume);
use IPFire::API::Protocol qw(handle_request event_allowed event_data);

local $ENV{TZ} = 'Europe/Berlin';
tzset();
my $now = 1798717635; # 31.12.2026 12:47:15 CET, live sample
my $updated = {date => {year=>2026,month=>12,day=>31}, time=>{hour=>12,minute=>47}, timestamp=>1798717620};
sub day { my ($d,$stamp,$rx,$tx)=@_; return {date=>{year=>2026,month=>12,day=>$d},timestamp=>$stamp,rx=>$rx,tx=>$tx}; }
sub month { my ($m,$stamp,$rx,$tx)=@_; return {date=>{year=>2026,month=>$m},timestamp=>$stamp,rx=>$rx,tx=>$tx}; }
my $raw = {vnstatversion=>'2.13',jsonversion=>'2',interfaces=>[
    {name=>'ppp0',updated=>$updated,traffic=>{total=>{rx=>93714918399178,tx=>36721365040051},
        day=>[day(30,1798585200,148607715237,23957199804), day(31,1798671600,32782960786,17564152617)],
        month=>[month(11,1793487600,1631904155884,438418998476),month(12,1796079600,2904526698468,583983279821)]}},
    {name=>'red0',updated=>$updated,traffic=>{total=>{rx=>96542024810715,tx=>38301424441536},
        day=>[day(31,1798671600,33568045870,18076762222)],month=>[month(12,1796079600,2958139894283,614613450873)]}},
    {name=>'eth3',updated=>$updated,traffic=>{total=>{rx=>0,tx=>0},day=>[day(31,1798671600,0,0)],month=>[month(12,1796079600,0,0)]}},
    {name=>'blue0',updated=>{date=>{year=>2023,month=>3,day=>7},time=>{hour=>20,minute=>29},timestamp=>1678217340},traffic=>{
        total=>{rx=>236497074951,tx=>6654400263815},day=>[],month=>[{date=>{year=>2023,month=>3},timestamp=>1677625200,rx=>0,tx=>0}]}},
]};
sub parse { IPFire::API::Diagnostics::_parse_vnstat(encode_json($_[0]),$_[1] // $now) }
sub view { IPFire::API::Diagnostics::_vnstat_view($_[0],$_[1] // $now) }
my $data=parse($raw);
ok($data, 'JSON schema 2 accepted');
my $v=view($data);
is_deeply([sort keys %{$v->{interfaces}}],[qw(blue0 eth3 ppp0 red0)], 'all database interfaces kept separate');
is($v->{source},'vnstat','source explicit');
is($v->{sampled_at},$now,'read timestamp explicit');
my $ppp=$v->{interfaces}{ppp0};
is($ppp->{calendar_basis},'local','live timestamps identify local calendar');
is($ppp->{age_seconds},15,'age of database update');
ok(!$ppp->{stale},'recent data not stale');
is_deeply($ppp->{day},{period=>'2026-12-31',period_start=>1798671600,rx_bytes=>32782960786,tx_bytes=>17564152617,total_bytes=>50347113403},'live daily sum exact bytes');
is_deeply($ppp->{month},{period=>'2026-12',period_start=>1796079600,rx_bytes=>2904526698468,tx_bytes=>583983279821,total_bytes=>3488509978289},'live monthly sum exact bytes');
is($v->{interfaces}{red0}{day}{rx_bytes},33568045870,'physical RED remains separate from PPP');
is($v->{interfaces}{eth3}{day}{total_bytes},0,'measured zero is not null');
is($v->{interfaces}{blue0}{day},undef,'retired interface has no current day');
is($v->{interfaces}{blue0}{month},undef,'old month with zero does not become current month');
ok($v->{interfaces}{blue0}{stale},'old database update marked stale');
is($v->{interfaces}{blue0}{total}{rx_bytes},236497074951,'historical lifetime counter preserved');
is(view($data,$now+91)->{interfaces},undef,'expired background cache not returned');
my $midnight=timelocal(0,0,0,1,0,2027);
my $near=decode_json(encode_json($raw));
$near->{interfaces}[0]{updated}={date=>{year=>2026,month=>12,day=>31},time=>{hour=>23,minute=>59},timestamp=>$midnight-60};
my $last=parse($near,$midnight-20);
is(view($last,$midnight-1)->{interfaces}{ppp0}{day}{period},'2026-12-31','before midnight last day still current');
is(view($last,$midnight)->{interfaces}{ppp0}{day},undef,'day does not roll forward falsely at midnight');
is(view($last,$midnight)->{interfaces}{ppp0}{month},undef,'month does not roll forward falsely at New Year');
my $utc=decode_json(encode_json($near));
$utc->{interfaces}[0]{updated}={date=>{year=>2026,month=>12,day=>31},time=>{hour=>22,minute=>59},timestamp=>$midnight-60};
my $utc_data=parse($utc,$midnight-20);
is(view($utc_data,$midnight)->{interfaces}{ppp0}{calendar_basis},'utc','detect UTC database clock');
is(view($utc_data,$midnight)->{interfaces}{ppp0}{day}{period},'2026-12-31','UTC day still current after local midnight');
my $bad=decode_json(encode_json($raw));
$bad->{interfaces}[0]{traffic}{day}[1]{rx}=-1;
is(view(parse($bad))->{interfaces}{ppp0}{day},undef,'malformed current counters are null');
$bad->{jsonversion}=1;
is(parse($bad),undef,'old schema with different units rejected');
is(IPFire::API::Diagnostics::_parse_vnstat('broken',$now),undef,'malformed JSON rejected');
is_deeply(view(parse({jsonversion=>2,interfaces=>[]}))->{interfaces},{},'valid empty database distinct from missing');
my $dir=tempdir(CLEANUP=>1);
local $ENV{IPFIRE_API_VNSTAT_FILE}="$dir/vnstat";
is(IPFire::API::Diagnostics::_vnstat_sample($now),undef,'missing executable unknown');
open my $f,'>',"$dir/vnstat" or die $!;
print {$f} "#!/bin/sh\n[ \"\$*\" = '--json s' ] || exit 1\ncat <<'EOF'\n", encode_json($raw),"\nEOF\n";
close $f; chmod 0700,"$dir/vnstat";
is_deeply(view(IPFire::API::Diagnostics::_vnstat_sample($now)), $v,'bounded fixed summary command returns same data');
my $req=encode_json({id=>'v',method=>'network.traffic_volume'});
my $mon={'monitoring.read'=>1}; my $status={'status.read'=>1};
is_deeply(decode_json(handle_request($req,$mon,0,sub {}))->{result},network_traffic_volume(),'method cached data');
is(decode_json(handle_request($req,$status,0,sub {}))->{error}{code},'access_denied','monitoring required');
ok(event_allowed($mon,'network.traffic_volume') && !event_allowed($status,'network.traffic_volume'),'event permissions');
is_deeply(event_data('network.traffic_volume'),network_traffic_volume(),'matching event');
done_testing();
