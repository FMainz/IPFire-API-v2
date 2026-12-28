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
use File::Path qw(make_path);
use Test::More;
use IPFire::API::System ();

my $dir = tempdir(CLEANUP => 1);
local $ENV{IPFIRE_API_LOADAVG_FILE} = "$dir/loadavg";
local $ENV{IPFIRE_API_MEMINFO_FILE} = "$dir/meminfo";
local $ENV{IPFIRE_API_CPU_STAT_FILE} = "$dir/stat";
local $ENV{IPFIRE_API_CPUINFO_FILE} = "$dir/cpuinfo";
local $ENV{IPFIRE_API_CPU_SYS_DIRECTORY} = "$dir/syscpu";
sub write_fixture {
    my ($path, $value) = @_;
    open my $file, '>', $path or die "Cannot write $path: $!";
    print {$file} $value;
    close $file or die "Cannot close $path: $!";
}

my $unknown_load = { map { $_ => undef } qw(1m 5m 15m) };
my $unknown_memory = { map { $_ => undef } qw(total available free buffers cached shared swap_total swap_free swap_used used use_percent) };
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
    used => 8192 * 1024, use_percent => 50,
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
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, "MemTotal: 10000 kB\nMemAvailable: 9219 kB\nMemFree: 1 kB\n");
my $usage = IPFire::API::System::_memory_info();
is($usage->{used}, 781 * 1024, 'used RAM is total minus available, not total minus free');
is($usage->{use_percent}, 7.81, 'used percentage is a numeric percentage');
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, "MemTotal: 300 kB\nMemAvailable: 299 kB\n");
is(IPFire::API::System::_memory_info()->{use_percent}, 0.33, 'percentage rounded to two decimals');
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, "MemTotal: 1024 kB\nMemAvailable: 1024 kB\n");
$usage = IPFire::API::System::_memory_info();
is_deeply([@$usage{qw(used use_percent)}], [0, 0], 'valid zero used bytes and percentage');
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, "MemTotal: 1024 kB\nMemAvailable: 2048 kB\n");
$usage = IPFire::API::System::_memory_info();
is_deeply([@$usage{qw(used use_percent)}], [undef, undef], 'inconsistent availability is unknown');
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, "MemTotal: 0 kB\nMemAvailable: 0 kB\n");
$usage = IPFire::API::System::_memory_info();
is_deeply([@$usage{qw(used use_percent)}], [undef, undef], 'zero total cannot produce a percentage');
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, "MemTotal: 1024 kB\nMemFree: 32 kB\n");
$usage = IPFire::API::System::_memory_info();
is_deeply([@$usage{qw(used use_percent)}], [undef, undef], 'missing MemAvailable is not estimated using a different formula');
my $unknown_cpu = { map { $_ => undef } qw(total idle user nice system idle_raw iowait irq softirq steal guest guest_nice) };
is_deeply(IPFire::API::System::_cpu_counters(), $unknown_cpu, 'missing proc stat is unavailable');
write_fixture($ENV{IPFIRE_API_CPU_STAT_FILE}, "cpu 100 20 30 400 50 6 7 8 9 10\ncpu0 1 2 3 4 5 6 7 8 9 10\n");
is_deeply(IPFire::API::System::_cpu_counters(), {
    total => 621, idle => 450, user => 100, nice => 20, system => 30, idle_raw => 400,
    iowait => 50, irq => 6, softirq => 7, steal => 8, guest => 9, guest_nice => 10,
}, 'raw counters preserve the legacy total and idle without double-counting guest time');
write_fixture($ENV{IPFIRE_API_CPU_STAT_FILE}, "cpu 100 20 30 400 50 6 7 8\n");
is_deeply(IPFire::API::System::_cpu_counters(), {
    total => 621, idle => 450, user => 100, nice => 20, system => 30, idle_raw => 400,
    iowait => 50, irq => 6, softirq => 7, steal => 8, guest => undef, guest_nice => undef,
}, 'optional guest counters can be missing');
write_fixture($ENV{IPFIRE_API_CPU_STAT_FILE}, "cpu 100 invalid 30 400 50 6 7 8\n");
is_deeply(IPFire::API::System::_cpu_counters(), {
    %$unknown_cpu, user => 100, system => 30, idle_raw => 400, iowait => 50, irq => 6, softirq => 7, steal => 8,
}, 'invalid inputs leave legacy aggregate values unavailable');
write_fixture($ENV{IPFIRE_API_CPU_STAT_FILE}, "cpu0 1 2 3 4 5 6 7 8 9 10\n");
is_deeply(IPFire::API::System::_cpu_counters(), $unknown_cpu, 'per-CPU row is not mistaken for aggregate');
is(IPFire::API::System::_cpu_frequency_mhz(), undef, 'missing frequency sources are unavailable');
write_fixture($ENV{IPFIRE_API_CPUINFO_FILE}, "processor : 0\ncpu MHz : 999.5\n\nprocessor : 1\ncpu MHz : 800.25\n\nprocessor : 2\ncpu MHz : 750.75\n\nprocessor : 3\ncpu MHz : 700\n\nprocessor : 4\n\n");
my $sys = $ENV{IPFIRE_API_CPU_SYS_DIRECTORY};
make_path(map { "$sys/cpu$_/cpufreq" } (0, 1, 2, 3, 5));
write_fixture("$sys/cpu0/cpufreq/scaling_cur_freq", "1200000\n");
write_fixture("$sys/cpu1/cpufreq/cpuinfo_cur_freq", "1600125\n");
write_fixture("$sys/cpu1/cpufreq/scaling_cur_freq", "1400000\n");
write_fixture("$sys/cpu2/cpufreq/scaling_cur_freq", "not-a-frequency\n");
write_fixture("$sys/cpu3/online", "0\n");
write_fixture("$sys/cpu3/cpufreq/scaling_cur_freq", "800000\n");
write_fixture("$sys/cpu5/cpufreq/scaling_cur_freq", "0\n");
is_deeply(IPFire::API::System::_cpu_frequency_mhz(), { 0 => 1200, 1 => 1600.125, 2 => 750.75, 3 => undef, 4 => undef, 5 => undef },
    'frequency prefers sysfs in MHz, falls back to cpuinfo and distinguishes unavailable CPUs');
{
    local $ENV{IPFIRE_API_CPU_SYS_DIRECTORY} = "$dir/no-sysfs";
    is_deeply(IPFire::API::System::_cpu_frequency_mhz(), { 0 => 999.5, 1 => 800.25, 2 => 750.75, 3 => 700, 4 => undef },
        'cpuinfo works when cpufreq sysfs is absent');
}
{
    local $ENV{IPFIRE_API_CPUINFO_FILE} = "$dir/no-cpuinfo";
    is_deeply(IPFire::API::System::_cpu_frequency_mhz(), { 0 => 1200, 1 => 1600.125, 2 => undef, 3 => undef, 5 => undef },
        'sysfs works without cpuinfo');
}
done_testing();
