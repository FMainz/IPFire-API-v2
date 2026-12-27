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

use File::Temp qw(tempdir);
use Test::More;
use IPFire::API::System ();

my $dir = tempdir(CLEANUP => 1);
local $ENV{IPFIRE_API_LOADAVG_FILE} = "$dir/loadavg";
local $ENV{IPFIRE_API_MEMINFO_FILE} = "$dir/meminfo";
sub write_fixture {
    my ($path, $value) = @_;
    open my $file, '>', $path or die "Cannot write $path: $!";
    print {$file} $value;
    close $file or die "Cannot close $path: $!";
}

my $unknown_load = { map { $_ => undef } qw(1m 5m 15m) };
my $unknown_memory = { map { $_ => undef } qw(total available free buffers cached shared swap_total swap_free swap_used) };
is_deeply(IPFire::API::System::_load_average(), $unknown_load, 'missing loadavg is unavailable');
is_deeply(IPFire::API::System::_memory_info(), $unknown_memory, 'missing meminfo is unavailable');
write_fixture($ENV{IPFIRE_API_LOADAVG_FILE}, "0.00 1.25 13.46 2/100 1234\n");
is_deeply(IPFire::API::System::_load_average(), { '1m' => 0, '5m' => 1.25, '15m' => 13.46 },
    'load averages retain fractional values and zero');
write_fixture($ENV{IPFIRE_API_LOADAVG_FILE}, "0.12 invalid 0.56 1/100 1234\n");
is_deeply(IPFire::API::System::_load_average(), $unknown_load, 'malformed loadavg is unavailable');
write_fixture($ENV{IPFIRE_API_LOADAVG_FILE}, "0.12 0.34\n");
is_deeply(IPFire::API::System::_load_average(), $unknown_load, 'short loadavg is unavailable');
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, <<'MEMINFO');
MemTotal: 16384 kB
MemAvailable: 8192 kB
MemFree: 2048 kB
Buffers: 128 kB
Cached: 4096 kB
Shmem: 512 kB
SwapTotal: 4096 kB
SwapFree: 1024 kB
SwapCached: 16 kB
MEMINFO
is_deeply(IPFire::API::System::_memory_info(), {
    total => 16384 * 1024, available => 8192 * 1024, free => 2048 * 1024,
    buffers => 128 * 1024, cached => 4096 * 1024, shared => 512 * 1024,
    swap_total => 4096 * 1024, swap_free => 1024 * 1024, swap_used => 3072 * 1024,
}, 'original memory fields, shared RAM and swap are all bytes');
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, "SwapTotal: 0 kB\nSwapFree: 0 kB\nShmem: 0 kB\n");
is_deeply(IPFire::API::System::_memory_info(), { %$unknown_memory, shared => 0, swap_total => 0, swap_free => 0, swap_used => 0 },
    'disabled swap and zero shared memory are numeric zero, not missing');
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, "SwapTotal: 2048 kB\nSwapFree: invalid kB\nShmem: 2 MB\n");
is_deeply(IPFire::API::System::_memory_info(), { %$unknown_memory, swap_total => 2048 * 1024 },
    'missing or malformed swap and shared values are unavailable');
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, "SwapTotal: 1024 kB\nSwapFree: 2048 kB\n");
is_deeply(IPFire::API::System::_memory_info(), { %$unknown_memory, swap_total => 1024 * 1024, swap_free => 2048 * 1024 },
    'inconsistent swap counters do not produce negative used bytes');
done_testing();
