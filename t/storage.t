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
use IPFire::API::Diagnostics ();
use IPFire::API::System ();

my $mounts = IPFire::API::Diagnostics::_parse_filesystems(<<'DF');
Filesystem Type 1B-blocks Used Avail Use% Inodes IUsed IFree IUse% Mounted on
/dev/sda2 ext4 100000 33000 65000 34% 1000 100 900 10% /
/dev/nvme0n1p1 vfat 50000 100 49900 1% 0 0 0 - /boot/efi
/dev/mapper/extra ext4 200000 10000 190000 5% 2000 0 2000 0% /mnt/Extra Disk
tmpfs tmpfs 200 200 -2 102% 100 99 1 99% /tmp
DF
is_deeply($mounts->{ '/' }, { source => '/dev/sda2', filesystem_type => 'ext4',
    total => 100000, used => 33000, available => 65000, use_percent => 34,
    inodes => { total => 1000, used => 100, available => 900, use_percent => 10 } },
    'byte and inode use by mountpoint');
is_deeply($mounts->{'/boot/efi'}{inodes}, {map { $_ => undef } qw(total used available use_percent)},
    'inode-less filesystem exposes unknown values, not zero capacity');
is($mounts->{'/mnt/Extra Disk'}{inodes}{used}, 0, 'mountpoint spaces and genuine zero inode use retained');
is($mounts->{'/tmp'}{available}, -2, 'negative available space is preserved');
is(IPFire::API::Diagnostics::_parse_filesystems("bad header\n"), undef, 'malformed header rejected');
is(IPFire::API::Diagnostics::_parse_filesystems("Filesystem Type x\ninvalid\n"), undef, 'malformed row rejected');
is_deeply(IPFire::API::Diagnostics::_parse_filesystems("Filesystem Type x\n"), {}, 'empty inventory distinct from unavailable');

my $dir = tempdir(CLEANUP => 1);
local $ENV{IPFIRE_API_DISKSTATS_FILE} = "$dir/diskstats";
is(IPFire::API::System::_block_counters(), undef, 'missing diskstats unavailable');
open my $f, '>', $ENV{IPFIRE_API_DISKSTATS_FILE} or die $!;
print {$f} <<'STATS';
 8 0 sda 10 0 40 0 20 0 80 0 0 90 0
 8 1 sda1 5 0 20 0 7 0 28 0 0 9 0
 259 0 nvme0n1 100 0 400 0 200 0 800 0 1 900 0
 259 1 nvme0n1p1 50 0 200 0 70 0 280 0 0 90 0
 9 0 md0 3 0 12 0 4 0 16 0 0 6 0
 179 0 mmcblk0 0 0 0 0 0 0 0 0 0 0 0
 253 0 dm-0 5 0 20 0 bad 0 28 0 0 9 0
STATS
close $f;
my $devices = IPFire::API::System::_block_counters();
is_deeply([sort keys %$devices], [qw(dm-0 md0 mmcblk0 nvme0n1 nvme0n1p1 sda sda1)], 'dynamic disk and partition inventory');
is_deeply($devices->{sda}, { reads => 10, sectors_read => 40, writes => 20,
    sectors_written => 80, io_in_progress => 0, io_time => 90 }, 'legacy sda data unchanged');
is($devices->{nvme0n1}{io_in_progress}, 1, 'NVMe I/O progress');
is($devices->{mmcblk0}{reads}, 0, 'zero counter is valid');
is($devices->{'dm-0'}, undef, 'bad device counters isolated');
local $ENV{IPFIRE_API_BLOCK_DIRECTORY} = "$dir/block";
is(IPFire::API::System::_raid_arrays(), undef, 'unavailable RAID source');
make_path("$dir/block/sda");
is_deeply(IPFire::API::System::_raid_arrays(), [], 'available source with no arrays');
my $md = "$dir/block/md0/md";
make_path($md);
sub raid_field {
    my ($field, $value) = @_;
    open my $h, '>', "$md/$field" or die $!;
    print {$h} "$value\n";
    close $h;
}
raid_field('level', 'raid1');
raid_field('array_state', 'active');
raid_field('raid_disks', 2);
raid_field('degraded', 1);
raid_field('sync_action', 'recover');
raid_field('sync_completed', '125 / 500');
is_deeply(IPFire::API::System::_raid_arrays(), [{
    name => 'md0', level => 'raid1', state => 'active', raid_disks => 2,
    degraded => 1, sync_action => 'recover', sync_completed_sectors => 125,
    sync_total_sectors => 500, sync_percent => 25
}], 'degraded RAID1 and rebuild progress');
raid_field('sync_action', 'idle');
raid_field('degraded', 0);
my ($array) = @{IPFire::API::System::_raid_arrays()};
is($array->{degraded}, 0, 'not degraded');
is($array->{sync_percent}, undef, 'idle array has no active sync progress');
done_testing();
