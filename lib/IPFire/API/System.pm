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

package IPFire::API::System;

use strict;
use warnings;

use Exporter 'import';
use File::Basename qw(basename);
use JSON::PP qw(decode_json);
use POSIX qw(uname);
use Sys::Hostname qw(hostname);
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);

use IPFire::API::Config qw(get_config);
use IPFire::API::Diagnostics qw(filesystem_snapshot ipv4_addresses_snapshot);
use IPFire::API::Red qw(red_status);
use IPFire::API::Smart qw(smart_snapshot smart_devices_snapshot);

our @EXPORT_OK = qw(system_info red_status red_traffic network_interfaces network_traffic network_vlans);

my $root_usage;
my $root_usage_expires = 0;
my %link_cache;
my $sensors_data;
my $sensors_expires = 0;
my $sensors_json = JSON::PP->new->utf8->max_depth(8);

sub system_info {
    my $release = _first_line('/etc/system-release');
    my $uptime = _first_line('/proc/uptime');
    my $seconds;
    if (defined $uptime && $uptime =~ /\A([0-9]+)(?:\.[0-9]+)?(?:\s|\z)/) {
        $seconds = 0 + $1;
    }

    my ($kernel_name, undef, $kernel_release, undef, $machine) = uname();
    my $sensors = _sensors_info();
    my $devices = _block_counters();
    return {
        hostname       => hostname(),
        ipfire_release => $release,
        uptime_seconds => $seconds,
        kernel_version => defined($kernel_name) ? $kernel_release : undef,
        %{_hardware_info($machine)},
        cpu            => _cpu_counters(),
        cpu_frequency_mhz => _cpu_frequency_mhz(),
        load_average   => _load_average(),
        memory         => _memory_info(),
        disk           => { root => _root_usage(), sda => $devices ? $devices->{sda} : undef,
                            filesystems => filesystem_snapshot(), devices => $devices, raid => _raid_arrays() },
        smart          => smart_snapshot(),
        smart_devices  => smart_devices_snapshot(),
        (defined($sensors) ? (sensors => $sensors) : ()),
    };
}

sub _sensors_info {
    my $now = clock_gettime(CLOCK_MONOTONIC);
    return $sensors_data if $now < $sensors_expires;
    $sensors_expires = $now + 60;
    $sensors_data = undef;

    my $sensors = $ENV{IPFIRE_API_SENSORS_FILE} // '/usr/bin/sensors';
    return undef unless -x $sensors && -x '/usr/bin/timeout';

    local $ENV{LC_ALL} = 'C';
    return undef unless open my $output, '-|', '/usr/bin/timeout', '-k', '0.1', '0.25', $sensors, '-j';
    my $size = read($output, my $json, 32769);
    return undef unless close($output) && defined($size) && $size <= 32768;

    my $data = eval { $sensors_json->decode($json) };
    $sensors_data = $data if ref($data) eq 'HASH' && keys %$data;
    return $sensors_data;
}

sub _fireinfo_profile {
    my $path = $ENV{IPFIRE_API_FIREINFO_FILE} // '/var/ipfire/fireinfo/profile';
    my $profile;
    if (open my $file, '<:raw', $path) {
        # The profile can be absent on a new installation. Limit the JSON read.
        my $size = read($file, my $content, 262145);
        if (defined($size) && $size <= 262144) {
            my $data = eval { decode_json($content) };
            $profile = $data->{profile} if ref($data) eq 'HASH';
        }
    }
    return ref($profile) eq 'HASH' ? $profile : {};
}

sub _hardware_info {
    my ($machine) = @_;
    my $profile = _fireinfo_profile();
    my $cpu = ref($profile->{cpu}) eq 'HASH' ? $profile->{cpu} : {};
    my $system = ref($profile->{system}) eq 'HASH' ? $profile->{system} : {};
    my $count = $cpu->{count};
    my $virtual = $system->{virtual};
    return {
        architecture => _profile_text($cpu->{arch}) // $machine,
        cpu_model    => _profile_text($cpu->{model_string}),
        cpu_count    => defined($count) && !ref($count) && $count =~ /\A[0-9]+\z/ ? 0 + $count : undef,
        model        => _profile_text($system->{model}),
        vendor       => _profile_text($system->{vendor}),
        virtual      => defined($virtual) && (!ref($virtual) || JSON::PP::is_bool($virtual))
            ? ($virtual ? JSON::PP::true : JSON::PP::false) : undef,
    };
}

sub _profile_text {
    my ($value) = @_;
    return defined($value) && !ref($value) && length($value) ? "$value" : undef;
}

sub _cpu_counters {
    my @keys = qw(user nice system idle_raw iowait irq softirq steal guest guest_nice);
    my %cpu = map { $_ => undef } (@keys, qw(total idle));
    my $line = _first_line($ENV{IPFIRE_API_CPU_STAT_FILE} // '/proc/stat');
    return \%cpu unless defined $line && $line =~ /\Acpu\s+(.+)\z/;
    my @fields = split /\s+/, $1;
    for my $i (0 .. $#keys) {
        $cpu{$keys[$i]} = 0 + $fields[$i] if defined($fields[$i]) && $fields[$i] =~ /\A[0-9]+\z/;
    }
    # Preserve the legacy total and combined idle counters. Guest time is already
    # included in user/nice and must not be added to the total a second time.
    unless (grep { !defined($cpu{$_}) } @keys[0 .. 7]) {
        $cpu{total} = 0;
        $cpu{total} += $cpu{$_} for @keys[0 .. 7];
        $cpu{idle} = $cpu{idle_raw} + $cpu{iowait};
    }
    return \%cpu;
}

sub _cpu_frequency_mhz {
    my %frequency;
    my $cpuinfo = $ENV{IPFIRE_API_CPUINFO_FILE} // '/proc/cpuinfo';
    if (open my $file, '<', $cpuinfo) {
        my $cpu;
        while (my $line = <$file>) {
            if ($line =~ /\Aprocessor\s*:\s*([0-9]+)\s*\z/) {
                $cpu = 0 + $1;
                $frequency{$cpu} = undef;
            } elsif ($line =~ /\A\s*\z/) {
                $cpu = undef;
            } elsif (defined($cpu) && $line =~ /\Acpu MHz\s*:\s*([0-9]+(?:\.[0-9]+)?)\s*\z/ && $1 > 0) {
                $frequency{$cpu} = 0 + $1;
            }
        }
    }

    my $directory = $ENV{IPFIRE_API_CPU_SYS_DIRECTORY} // '/sys/devices/system/cpu';
    if (opendir my $dir, $directory) {
        for my $entry (readdir $dir) {
            next unless $entry =~ /\Acpu([0-9]+)\z/;
            my $cpu = 0 + $1;
            my $path = "$directory/$entry";
            next unless -d $path;
            $frequency{$cpu} = undef unless exists $frequency{$cpu};
            my $online = _first_line("$path/online");
            if (defined($online) && $online eq '0') {
                $frequency{$cpu} = undef;
                next;
            }
            # Prefer the hardware-reported frequency, then the current cpufreq
            # policy value. Both sysfs readings use kHz; cpuinfo is already MHz.
            for my $name (qw(cpuinfo_cur_freq scaling_cur_freq)) {
                my $khz = _first_line("$path/cpufreq/$name");
                next unless defined($khz) && $khz =~ /\A[0-9]+\z/ && $khz > 0;
                $frequency{$cpu} = $khz / 1000;
                last;
            }
        }
        closedir $dir;
    }
    return keys(%frequency) ? \%frequency : undef;
}

sub _load_average {
    my @keys = qw(1m 5m 15m);
    my %load = map { $_ => undef } @keys;
    my $line = _first_line($ENV{IPFIRE_API_LOADAVG_FILE} // '/proc/loadavg');
    return \%load unless defined $line;
    my @fields = split ' ', $line;
    return \%load if @fields < 3 || grep { !/\A[0-9]+(?:\.[0-9]+)?\z/ } @fields[0 .. 2];
    @load{@keys} = map { 0 + $_ } @fields[0 .. 2];
    return \%load;
}

sub _memory_info {
    my %keys = (MemTotal => 'total', MemAvailable => 'available', MemFree => 'free',
        Buffers => 'buffers', Cached => 'cached', Shmem => 'shared',
        SwapTotal => 'swap_total', SwapFree => 'swap_free');
    my %memory = map { $_ => undef } (values %keys, qw(swap_used used use_percent));
    my $path = $ENV{IPFIRE_API_MEMINFO_FILE} // '/proc/meminfo';
    if (open my $file, '<', $path) {
        while (my $line = <$file>) {
            next unless $line =~ /\A(\w+):\s+([0-9]+)\s+kB\s*\z/ && exists $keys{$1};
            $memory{$keys{$1}} = $2 * 1024;
        }
    }
    if (defined($memory{total}) && $memory{total} > 0
            && defined($memory{available}) && $memory{available} <= $memory{total}) {
        $memory{used} = $memory{total} - $memory{available};
        $memory{use_percent} = 0 + sprintf('%.2f', 100 * $memory{used} / $memory{total});
    }
    if (defined($memory{swap_total}) && defined($memory{swap_free})
            && $memory{swap_free} <= $memory{swap_total}) {
        $memory{swap_used} = $memory{swap_total} - $memory{swap_free};
    }
    return \%memory;
}

sub _root_usage {
    my $now = clock_gettime(CLOCK_MONOTONIC);
    return $root_usage if $now < $root_usage_expires;

    my %usage = map { $_ => undef } qw(total used available use_percent);
    # Share a sample across connections instead of spawning df for each event.
    local $ENV{LC_ALL} = 'C';
    if (open my $df, '-|', 'df', '-P', '-B1', '/') {
        my $header = <$df>;
        my $line = <$df>;
        if (close($df) && defined $line
                && $line =~ /\s([0-9]+)\s+([0-9]+)\s+(-?[0-9]+)\s+([0-9]+)%\s+\/\s*\z/) {
            @usage{qw(total used available use_percent)} = map { 0 + $_ } ($1, $2, $3, $4);
        }
    }
    $root_usage_expires = $now + 5;
    return $root_usage = \%usage;
}

sub _block_counters {
    my $path = $ENV{IPFIRE_API_DISKSTATS_FILE} // '/proc/diskstats';
    return undef unless open my $file, '<', $path;
    my %devices;
    while (my $line = <$file>) {
        my @fields = split ' ', $line;
        next unless @fields >= 3 && $fields[0] =~ /\A[0-9]+\z/
            && $fields[1] =~ /\A[0-9]+\z/ && $fields[2] =~ /\A[\w.-]+\z/;
        my $name = $fields[2];
        my @values = @fields[3, 5, 7, 9, 11, 12];
        if (@fields < 14 || grep { !defined($_) || !/\A[0-9]+\z/ } @values) {
            $devices{$name} = undef;
            next;
        }
        my %counters;
        @counters{qw(reads sectors_read writes sectors_written io_in_progress io_time)}
            = map { 0 + $_ } @values;
        $devices{$name} = \%counters;
    }
    return \%devices;
}

# MD arrays expose their state and resynchronisation progress through sysfs.
# Read only: no mdadm invocation, device opens, or changes to the array.
sub _raid_arrays {
    my $directory = $ENV{IPFIRE_API_BLOCK_DIRECTORY} // '/sys/block';
    return undef unless opendir(my $dir, $directory);
    my @arrays;
    for my $name (sort readdir $dir) {
        next unless $name =~ /\A[a-zA-Z0-9][a-zA-Z0-9._-]*\z/ && -d "$directory/$name/md";
        my $base = "$directory/$name/md";
        my $action = _first_line("$base/sync_action");
        my ($done, $total);
        my $progress = _first_line("$base/sync_completed");
        if (defined($action) && $action ne 'idle' && defined($progress)
                && $progress =~ /\A([0-9]+)\s*\/\s*([0-9]+)\z/) {
            ($done, $total) = (0 + $1, 0 + $2);
        }
        my $percent = defined($done) && $total > 0 && $done <= $total
            ? 0 + sprintf('%.2f', 100 * $done / $total) : undef;
        my $raid_disks = _first_line("$base/raid_disks");
        my $degraded = _first_line("$base/degraded");
        push @arrays, {
            name => $name, level => _first_line("$base/level"),
            state => _first_line("$base/array_state"),
            raid_disks => defined($raid_disks) && $raid_disks =~ /\A[0-9]+\z/ ? 0 + $raid_disks : undef,
            degraded => defined($degraded) && $degraded =~ /\A[0-9]+\z/ ? 0 + $degraded : undef,
            sync_action => $action, sync_completed_sectors => $done,
            sync_total_sectors => $total, sync_percent => $percent,
        };
    }
    return \@arrays;
}

sub _first_line {
    my ($path) = @_;

    open my $file, '<', $path or return;
    my $line = <$file>;
    return unless defined $line;
    $line =~ s/\s+\z//;
    return length($line) ? $line : undef;
}

sub red_traffic {
    my $unavailable = { rx_bytes => undef, tx_bytes => undef };
    my $counters = _interface_counters(_red_wan_device());
    return $unavailable unless $counters
        && defined $counters->{rx_bytes} && defined $counters->{tx_bytes};

    return $counters;
}

sub network_interfaces {
    my $devices = _ethernet_devices();
    my $network = _fireinfo_profile()->{network};
    $network = {} unless ref($network) eq 'HASH';
    my %result = (interfaces => {});
    my $addresses = ipv4_addresses_snapshot();
    for my $zone (qw(red green orange blue)) {
        my $device = $devices ? $devices->{$zone} : undef;
        my $configured = $network->{$zone};
        if (!defined($configured) || (ref($configured) && !JSON::PP::is_bool($configured))) {
            $configured = $devices ? defined($device) : undef;
        }
        $result{$zone} = defined($configured) ? ($configured ? JSON::PP::true : JSON::PP::false) : undef;
        my $interface = _interface_data($device);
        if ($interface) {
            %$interface = (%$interface, %{_interface_hardware($device)},
                ipv4_addresses => defined($addresses) ? $addresses->{$device} : undef);
        }
        $result{interfaces}{$zone} = $interface;
    }
    return \%result;
}

sub network_traffic {
    my $devices = _ethernet_devices() // {};
    $devices->{red} = _red_wan_device();
    return { interfaces => {
        map { $_ => _interface_data($devices->{$_}) } qw(red green orange blue)
    } };
}

sub _red_wan_device {
    my $directory = $ENV{IPFIRE_API_RED_DIRECTORY} // '/var/ipfire/red';
    return _first_line("$directory/iface");
}

sub network_vlans {
    my $file_path = $ENV{IPFIRE_API_VLANS_FILE} // '/var/ipfire/ethernet/vlans';
    return { vlans => undef } unless open my $file, '<', $file_path;
    my %settings;
    while (my $line = <$file>) {
        my ($key, $value) = $line =~ /\A\s*([A-Z_]+)\s*=\s*(.*?)\s*\z/;
        $settings{$key} = $value =~ s/\A(['"])(.*)\1\z/$2/r if defined $key;
    }

    my $net = $ENV{IPFIRE_API_NET_DIRECTORY} // '/sys/class/net';
    my $devices = _ethernet_devices() // {};
    my %parents;
    if (opendir(my $dir, $net)) {
        for my $device (sort readdir $dir) {
            next unless _valid_interface($device);
            # VLAN interfaces can inherit the parent's MAC address.
            my $ifindex = _first_line("$net/$device/ifindex");
            my $iflink = _first_line("$net/$device/iflink");
            next if defined($ifindex) && defined($iflink) && $ifindex ne $iflink;
            my $mac = _first_line("$net/$device/address");
            $parents{lc $mac} //= $device if defined $mac;
        }
    }
    my $mac_pattern = qr/\A(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\z/i;
    my @vlans;
    for my $zone (qw(red green orange blue)) {
        my $key = uc $zone;
        my $id = $settings{$key . '_VLAN_ID'};
        next unless defined($id) && $id =~ /\A[0-9]{1,4}\z/ && $id >= 1 && $id <= 4094;
        my $parent = $settings{$key . '_PARENT_DEV'};
        my $parent_mac = defined($parent) && $parent =~ $mac_pattern ? lc $parent : undef;
        my $parent_device = defined($parent_mac) ? $parents{$parent_mac}
            : _valid_interface($parent) && -d "$net/$parent" ? $parent : undef;
        my $device = $devices->{$zone};
        my $mac = $settings{$key . '_MAC_ADDRESS'};
        push @vlans, {
            zone => $zone, vlan_id => 0 + $id, parent_device => $parent_device,
            parent_mac_address => $parent_mac, zone_device => $device,
            zone_interface_present => defined($device) && -d "$net/$device" ? JSON::PP::true : JSON::PP::false,
            mac_address => defined($mac) && $mac =~ $mac_pattern ? lc $mac : undef,
        };
    }
    return { vlans => \@vlans };
}

sub _ethernet_devices {
    my $path = get_config()->{ethernet_settings_file};
    return undef unless open my $file, '<', $path;
    my %devices;
    while (my $line = <$file>) {
        # IPFire can append the lower device, as in blue0@green0.
        my ($zone, $device) = $line =~ /\A(RED|GREEN|ORANGE|BLUE)_DEV=['"]?([A-Za-z0-9_.:-]+)(?:\@[A-Za-z0-9_.:-]+)?['"]?\s*\z/;
        $devices{lc($zone)} = $device if defined $zone && _valid_interface($device);
    }
    return \%devices;
}

sub _interface_data {
    my ($device) = @_;
    my $counters = _interface_counters($device);
    return $counters ? { device => $device, %$counters } : undef;
}

sub _valid_interface {
    my ($device) = @_;
    return defined $device && $device =~ /\A[A-Za-z0-9_.:-]+\z/ && $device !~ /\A\.{1,2}\z/;
}

sub _interface_hardware {
    my ($device) = @_;
    my $net_directory = $ENV{IPFIRE_API_NET_DIRECTORY} // '/sys/class/net';
    my $path = "$net_directory/$device";
    my $driver_path = readlink "$path/device/driver";
    my $bus_path = readlink "$path/device";
    my $mac = _first_line("$path/address");
    my $mtu = _first_line("$path/mtu");
    my $speed = _first_line("$path/speed");
    my $duplex = lc(_first_line("$path/duplex") // '');
    my $carrier = _first_line("$path/carrier");
    my %hardware = (
        %{_link_capabilities($device, $path)},
        mac_address => $mac,
        mtu => defined($mtu) && $mtu =~ /\A[0-9]+\z/ ? 0 + $mtu : undef,
        operstate => _first_line("$path/operstate"),
        speed_mbps => defined($speed) && $speed =~ /\A[1-9][0-9]*\z/ ? 0 + $speed : undef,
        duplex => $duplex =~ /\A(?:full|half)\z/ ? $duplex : undef,
        link_detected => defined($carrier) && $carrier =~ /\A[01]\z/
            ? ($carrier ? JSON::PP::true : JSON::PP::false) : undef,
        vendor_id => _first_line("$path/device/vendor"),
        device_id => _first_line("$path/device/device"),
    );
    $hardware{driver} //= basename($driver_path) if defined $driver_path;
    $hardware{bus_info} //= basename($bus_path) if defined $bus_path;
    return \%hardware;
}

sub _link_capabilities {
    my ($device, $path) = @_;
    my $now = clock_gettime(CLOCK_MONOTONIC);
    delete $link_cache{$_} for grep { $link_cache{$_}{expires} <= $now } keys %link_cache;
    return $link_cache{$path}{data} if exists $link_cache{$path};

    my %mode_keys = (
        'Supported link modes' => 'supported_link_modes',
        'Advertised link modes' => 'advertised_link_modes',
        'Link partner advertised link modes' => 'link_partner_advertised_link_modes',
    );
    my %driver_keys = (
        driver => 'driver', version => 'driver_version',
        'firmware-version' => 'firmware_version', 'bus-info' => 'bus_info',
    );
    my %data = map { $_ => undef } (values(%mode_keys), values(%driver_keys),
        qw(max_supported_speed_mbps supports_auto_negotiation auto_negotiation));
    my $ethtool = $ENV{IPFIRE_API_ETHTOOL_FILE} // '/usr/sbin/ethtool';
    # These optional queries run on the event loop. Bound their time and share results.
    if ($device !~ /\A-/ && -d "$path/device" && -x $ethtool && -x '/usr/bin/timeout') {
        local $ENV{LC_ALL} = 'C';
        my @command = ('/usr/bin/timeout', '-k', '0.1', '0.25', $ethtool);
        if (open my $info, '-|', @command, '-i', $device) {
            while (my $line = <$info>) {
                my ($key, $value) = $line =~ /\A(driver|version|firmware-version|bus-info):\s*(\S.*?)\s*\z/;
                $data{$driver_keys{$key}} = $value if defined $key;
            }
        }
        if (open my $info, '-|', @command, $device) {
            my $mode_key;
            while (my $line = <$info>) {
                if ($line =~ /\A\s*(Supported link modes|Advertised link modes|Link partner advertised link modes):[ \t]*(.*)/) {
                    $mode_key = $mode_keys{$1};
                    $data{$mode_key} = [grep { /\A[0-9]+base\S+\/(?:Half|Full)\z/ } split ' ', $2];
                    next;
                }
                if (defined $mode_key && $line =~ /\A\s+[0-9]+base/) {
                    push @{$data{$mode_key}}, grep { /\A[0-9]+base\S+\/(?:Half|Full)\z/ } split ' ', $line;
                    next;
                }
                $mode_key = undef;
                if ($line =~ /\A\s*Supports auto-negotiation:\s*(Yes|No)\s*\z/i) {
                    $data{supports_auto_negotiation} = lc($1) eq 'yes' ? JSON::PP::true : JSON::PP::false;
                } elsif ($line =~ /\A\s*Auto-negotiation:\s*(on|off)\s*\z/i) {
                    $data{auto_negotiation} = lc($1) eq 'on' ? JSON::PP::true : JSON::PP::false;
                }
            }
        }
        for my $mode (@{$data{supported_link_modes} // []}) {
            my ($speed) = $mode =~ /\A([0-9]+)base/;
            $data{max_supported_speed_mbps} = 0 + $speed if $speed > ($data{max_supported_speed_mbps} // 0);
        }
    }
    $link_cache{$path} = { expires => $now + 60, data => \%data };
    return \%data;
}

sub _interface_counters {
    my ($device) = @_;
    return undef unless _valid_interface($device);
    my $net_directory = $ENV{IPFIRE_API_NET_DIRECTORY} // '/sys/class/net';
    return undef unless -d "$net_directory/$device";
    my $statistics = "$net_directory/$device/statistics";
    my $rx_bytes = _first_line("$statistics/rx_bytes");
    my $tx_bytes = _first_line("$statistics/tx_bytes");
    return {
        rx_bytes => defined($rx_bytes) && $rx_bytes =~ /\A[0-9]+\z/ ? 0 + $rx_bytes : undef,
        tx_bytes => defined($tx_bytes) && $tx_bytes =~ /\A[0-9]+\z/ ? 0 + $tx_bytes : undef,
    };
}

1;
