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
use File::Path qw(make_path);
use Time::HiRes qw(sleep);
use IPFire::API::Smart qw(smart_snapshot smart_devices_snapshot poll_smart stop_smart);

my $dir = tempdir(CLEANUP => 1);
local $ENV{IPFIRE_API_BLOCK_DIRECTORY} = "$dir/block";
local $ENV{IPFIRE_API_SMARTCTL_FILE} = "$dir/smartctl";
make_path("$dir/ata1/disk", "$dir/ata2/disk", "$dir/block/sda", "$dir/block/sdb",
    "$dir/block/nvme0n1/device", "$dir/block/loop0", "$dir/block/sr0/device", "$dir/block/md0/md");
symlink "$dir/ata1/disk", "$dir/block/sda/device" or die $!;
symlink "$dir/ata2/disk", "$dir/block/sdb/device" or die $!;
open my $f, '>', "$dir/smartctl" or die $!;
print {$f} <<'SMART';
#!/bin/sh
echo "$*" >> "$0.calls"
case "$*" in
    '-j -d sat -n standby,3,5 -H -A -l error /dev/sda')
        if [ -e "$0.sleep" ]; then
            echo '{"smartctl":{"messages":[{"string":"Device is in STANDBY mode, exit(3)"}]}}'
            exit 3
        fi
        echo '{"smart_status":{"passed":true},"temperature":{"current":36},"power_on_time":{"hours":120},"power_cycle_count":4,"ata_smart_error_log":{"summary":{"count":0}}}'
        exit 0 ;;
    '-j -d sat -n standby,3,5 -H -A -l error /dev/sdb')
        echo '{"smartctl":{"messages":[{"string":"Power mode check not supported"}]}}'
        exit 5 ;;
    *) exit 1 ;;
esac
SMART
close $f;
chmod 0700, "$dir/smartctl";

sub cycle {
    my ($now) = @_;
    for (1 .. 100) {
        my $next = poll_smart($now);
        return 1 if $next > $now + 10;
        sleep 0.02;
        $now += 0.3;
    }
    return 0;
}
is(smart_devices_snapshot(), undef, 'not sampled initially');
ok(cycle(0), 'first sample completes asynchronously');
my $smart = smart_snapshot();
my $devices = smart_devices_snapshot();
is_deeply([sort keys %$devices], [qw(nvme0n1 sda sdb)], 'discovery excludes dummy, optical and RAID devices');
is($smart->{temperature}, 36, 'legacy sda data available');
is($devices->{sda}{power_state}, 'active', 'awake ATA drive measured');
is($devices->{sdb}{power_state}, 'unknown', 'unsupported ATA power check remains unknown');
is($devices->{nvme0n1}{power_state}, 'unknown', 'NVMe state deliberately not guessed');
is($devices->{nvme0n1}{sampled_at}, undef, 'NVMe was not probed');
open my $calls, '<', "$dir/smartctl.calls" or die $!;
my @calls = <$calls>;
close $calls;
is(scalar @calls, 2, 'only direct ATA devices probed');
open my $sleep, '>', "$dir/smartctl.sleep" or die $!;
close $sleep;
ok(cycle(3601), 'second sample completes');
$devices = smart_devices_snapshot();
is($devices->{sda}{power_state}, 'standby', 'standby exit and message explicitly identified');
is($devices->{sda}{temperature}, 36, 'cached SMART metric preserved during standby');
is($devices->{sda}{sampled_at}, $smart->{sampled_at}, 'last successful measurement timestamp retained');
ok($devices->{sda}{power_state_sampled_at} >= $smart->{sampled_at}, 'separate observation timestamp');
is_deeply(smart_snapshot(), $smart, 'legacy cached sample unchanged during standby');
unlink "$dir/block/sda/device" or die $!;
ok(cycle(7202), 'third sample completes after removal');
ok(!exists smart_devices_snapshot()->{sda} && !defined smart_snapshot(), 'removed disk not reported');
stop_smart();
done_testing();
