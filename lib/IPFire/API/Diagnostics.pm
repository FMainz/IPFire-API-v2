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

package IPFire::API::Diagnostics;

use strict;
use warnings;

use Errno qw(EINTR);
use Exporter 'import';
use File::Temp;
use JSON::PP qw(encode_json decode_json);
use POSIX qw(WNOHANG strftime);
use Socket qw(AF_INET inet_pton);

use IPFire::API::Certificates qw(certificate_status);
use IPFire::API::Red qw(red_gateway_context);
use IPFire::API::OpenVPN qw(openvpn_sample openvpn_view);

our @EXPORT_OK = qw(network_neighbors network_routes network_conntrack network_gateway_latency network_traffic_volume vpn_openvpn certificates_status filesystem_snapshot ipv4_addresses_snapshot poll_diagnostics stop_diagnostics);

my $snapshot = {};
my $next_sample = 0;
my $job;

sub filesystem_snapshot { return $snapshot->{filesystems}; }
sub ipv4_addresses_snapshot { return $snapshot->{ipv4_addresses}; }
sub network_neighbors { return { neighbors => $snapshot->{neighbors} }; }
sub network_routes { return { routes => $snapshot->{routes}, ipsec_routes => $snapshot->{ipsec_routes} }; }
# The kernel exposes these counters directly; reading them does not walk
# the connection table or disclose addresses or ports.
sub _conntrack_counter {
    my ($path) = @_;
    open my $file, '<', $path or return undef;
    my $line = <$file>;
    return undef unless defined($line) && $line =~ /\A([0-9]+)\s*\z/;
    return 0 + $1;
}

sub network_conntrack {
    my $directory = $ENV{IPFIRE_API_CONNTRACK_DIRECTORY} // '/proc/sys/net/netfilter';
    my $breakdown = $snapshot->{conntrack_breakdown};
    my $now = time();
    $breakdown = undef if $breakdown && ($now < $breakdown->{sampled_at}
        || $now - $breakdown->{sampled_at} > 90);
    return {
        count => _conntrack_counter("$directory/nf_conntrack_count"),
        limit => _conntrack_counter("$directory/nf_conntrack_max"),
        breakdown => $breakdown,
    };
}

# IPFire's connections.cgi uses this read-only helper to expose the kernel's
# /proc/net/nf_conntrack. Aggregate the stream in the background without
# storing, logging, or returning addresses, ports or individual records.
my %conntrack_protocols = (
    1 => 'icmp', 2 => 'igmp', 4 => 'ipip', 6 => 'tcp', 17 => 'udp',
    33 => 'dccp', 41 => 'ipv6', 47 => 'gre', 50 => 'esp', 51 => 'ah',
    58 => 'icmpv6', 132 => 'sctp', 136 => 'udplite',
);
my %tcp_states = map { $_ => 1 } qw(NONE SYN_SENT SYN_RECV ESTABLISHED
    FIN_WAIT CLOSE_WAIT LAST_ACK TIME_WAIT CLOSE SYN_SENT2);
use constant CONNTRACK_MAX_RECORDS => 262144;

sub _aggregate_conntrack {
    my ($reader, $max_records) = @_;
    my (%protocol, %family, %tcp, %reply);
    my $total = 0;
    local $! = 0;
    while (defined(my $line = <$reader>)) {
        return undef if ++$total > $max_records || length($line) > 4096;
        # The numeric L4 protocol is authoritative even when Linux prints
        # "unknown". Offloaded entries can omit the numeric timeout.
        return undef unless $line =~ /\A\s*(ipv4|ipv6)\s+(2|10)\s+[a-z0-9_-]+\s+([0-9]{1,3})\s+(.*)\buse=[0-9]+\s*\n\z/;
        my ($af, $afnum, $number, $rest) = ($1, $2, 0 + $3, $4);
        return undef if $number > 255 || ($af eq 'ipv4' ? $afnum != 2 : $afnum != 10)
            || $rest !~ /(?:^|\s)src=\S+\s+dst=\S+(?:\s|$)/;
        my $name = $conntrack_protocols{$number} // "protocol_$number";
        ++$protocol{$name};
        ++$family{$af};
        ++$reply{$rest =~ /(?:^|\s)\[UNREPLIED\](?:\s|$)/ ? 'unreplied' : 'reply_seen'};
        if ($number == 6) {
            my ($state) = $rest =~ /\A(?:[0-9]+\s+)?([A-Z0-9_]+)\s+/;
            ++$tcp{defined($state) && $tcp_states{$state} ? $state : 'unknown'};
        }
    }
    return undef if $!;
    return { total => $total, by_protocol => \%protocol, by_family => \%family,
        tcp_states => \%tcp, reply_status => \%reply };
}

sub _conntrack_breakdown {
    my ($now) = @_;
    my $helper = $ENV{IPFIRE_API_CONNTRACK_TABLE_FILE} // '/usr/local/bin/getconntracktable';
    return undef unless -x $helper && -x '/usr/bin/timeout';
    # Fixed command, limited runtime and maximum rows; partial or failed
    # downloads are never represented as a successful aggregate.
    my $pid = open my $reader, '-|';
    return undef unless defined $pid;
    if ($pid == 0) {
        open STDERR, '>', '/dev/null' or POSIX::_exit(1);
        exec '/usr/bin/timeout', '-k', '0.5', '3', $helper or POSIX::_exit(1);
    }
    my $result = _aggregate_conntrack($reader, CONNTRACK_MAX_RECORDS);
    my $ok = close $reader;
    return undef unless $result && $ok;
    $result->{sampled_at} = $now;
    return $result;
}

sub certificates_status {
    return $snapshot->{certificates} // { apache => { status => 'unavailable' }, openvpn => { clients => undef } };
}

sub _command { return _command_timeout('1', @_); }

sub _command_timeout {
    my ($timeout, @args) = @_;
    return unless -x '/usr/bin/timeout';
    my $pid = open my $reader, '-|';
    return unless defined $pid;
    if ($pid == 0) {
        open STDERR, '>&', \*STDOUT or POSIX::_exit(1);
        exec '/usr/bin/timeout', '-k', '0.5', $timeout, @args or POSIX::_exit(1);
    }
    my $output = '';
    my $size;
    while (length($output) <= 262144) {
        $size = sysread($reader, my $chunk, 8192);
        next if !defined($size) && $! == EINTR;
        last unless $size;
        $output .= $chunk;
    }
    my $ok = close $reader;
    my $status = $?;
    return unless defined($size) && length($output) <= 262144;
    return ($output, $ok, $status);
}

# vnStat is IPFire's Net-Traffic data source. JSON schema 2 reports bytes.
# Read the compact summary in the existing background worker, not on demand
# per WebSocket client. Period dates and database update times are independent
# of the live kernel counters. Do not combine PPP, VLAN and physical interfaces.
use constant VNSTAT_MAX_AGE => 600;
use constant VNSTAT_MAX_INTERFACES => 256;

sub _vnstat_uint {
    my ($v, $maximum) = @_;
    return undef if !defined($v) || ref($v) || $v !~ /\A(?:0|[1-9][0-9]{0,18})\z/;
    return undef if length($v) > length($maximum)
        || (length($v) == length($maximum) && "$v" gt "$maximum");
    return 0 + $v;
}

sub _vnstat_bytes {
    my ($row) = @_;
    return undef unless ref($row) eq 'HASH';
    my $max = 9223372036854775807;
    my $rx = _vnstat_uint($row->{rx}, $max);
    my $tx = _vnstat_uint($row->{tx}, $max);
    return undef unless defined($rx) && defined($tx) && $rx <= $max - $tx;
    return { rx_bytes => $rx, tx_bytes => $tx, total_bytes => $rx + $tx };
}

sub _vnstat_date {
    my ($date, $day) = @_;
    return undef unless ref($date) eq 'HASH';
    my $y = _vnstat_uint($date->{year}, 9999);
    my $m = _vnstat_uint($date->{month}, 12);
    return undef unless $y && $m;
    return sprintf('%04d-%02d', $y, $m) unless $day;
    my $d = _vnstat_uint($date->{day}, 31);
    return $d ? sprintf('%04d-%02d-%02d', $y, $m, $d) : undef;
}

sub _vnstat_basis {
    my ($updated, $stamp) = @_;
    return undef unless defined($stamp) && ref($updated->{time}) eq 'HASH';
    my $date = _vnstat_date($updated->{date}, 1);
    my $hour = _vnstat_uint($updated->{time}{hour}, 23);
    my $min = _vnstat_uint($updated->{time}{minute}, 59);
    return undef unless $date && defined($hour) && defined($min);
    my $label = sprintf('%s %02d:%02d', $date, $hour, $min);
    # vnStat can use UTC instead of local time. Infer the actual calendar
    # convention from the persisted timestamp and its matching date/time.
    return 'local' if strftime('%Y-%m-%d %H:%M', localtime($stamp)) eq $label;
    return 'utc' if strftime('%Y-%m-%d %H:%M', gmtime($stamp)) eq $label;
    return undef;
}

sub _parse_vnstat {
    my ($output, $now) = @_;
    my $raw = eval { JSON::PP->new->max_depth(16)->decode($output) };
    return undef unless ref($raw) eq 'HASH' && defined($raw->{jsonversion})
        && !ref($raw->{jsonversion}) && $raw->{jsonversion} eq '2'
        && ref($raw->{interfaces}) eq 'ARRAY' && @{$raw->{interfaces}} <= VNSTAT_MAX_INTERFACES;
    my %interfaces;
    for my $iface (@{$raw->{interfaces}}) {
        return undef unless ref($iface) eq 'HASH' && defined($iface->{name})
            && !ref($iface->{name}) && $iface->{name} =~ /\A[A-Za-z0-9_.:-]{1,15}\z/
            && !exists($interfaces{$iface->{name}}) && ref($iface->{traffic}) eq 'HASH';
        my $updated = ref($iface->{updated}) eq 'HASH' ? $iface->{updated} : {};
        my $stamp = _vnstat_uint($updated->{timestamp}, 253402300799);
        my $entry = { updated_at => $stamp, calendar_basis => _vnstat_basis($updated, $stamp),
            total => _vnstat_bytes($iface->{traffic}{total}) };
        for my $period (qw(day month)) {
            my $rows = $iface->{traffic}{$period};
            return undef unless ref($rows) eq 'ARRAY' && @$rows <= 2;
            my %periods;
            for my $r (@$rows) {
                next unless ref($r) eq 'HASH';
                my $date = _vnstat_date($r->{date}, $period eq 'day');
                my $start = _vnstat_uint($r->{timestamp}, 253402300799);
                my $bytes = _vnstat_bytes($r);
                next unless $date && defined($start) && defined($stamp) && $start <= $stamp && $bytes;
                return undef if exists $periods{$date};
                $periods{$date} = { %$bytes, period => $date, period_start => $start };
            }
            $entry->{$period} = \%periods;
        }
        $interfaces{$iface->{name}} = $entry;
    }
    return { source => 'vnstat', sampled_at => $now, interfaces => \%interfaces };
}

sub _vnstat_sample {
    my ($now) = @_;
    my $tool = $ENV{IPFIRE_API_VNSTAT_FILE} // '/usr/bin/vnstat';
    return undef unless -x $tool;
    my ($output, $ok) = _command_timeout('3', $tool, '--json', 's');
    return undef unless $ok;
    return _parse_vnstat($output, $now);
}

sub _vnstat_view {
    my ($data, $now) = @_;
    return { source => 'vnstat', sampled_at => undef, interfaces => undef }
        unless $data && $now >= $data->{sampled_at} && $now - $data->{sampled_at} <= 90;
    my %interfaces;
    for my $name (keys %{$data->{interfaces}}) {
        my $entry = $data->{interfaces}{$name};
        my $stamp = $entry->{updated_at};
        my $age = defined($stamp) ? $now - $stamp : undef;
        my $stale = !defined($age) || $age < 0 || $age > VNSTAT_MAX_AGE;
        my ($day, $month);
        if (defined($age) && $age >= 0 && $entry->{calendar_basis}) {
            my @clock = $entry->{calendar_basis} eq 'utc' ? gmtime($now) : localtime($now);
            $day = $entry->{day}{strftime('%Y-%m-%d', @clock)};
            $month = $entry->{month}{strftime('%Y-%m', @clock)};
        }
        # A previous period is never substituted for the current one. Inactive
        # interfaces may have old database totals but no current day/month.
        $interfaces{$name} = { updated_at => $stamp, age_seconds => $age,
            stale => $stale ? JSON::PP::true : JSON::PP::false,
            calendar_basis => $entry->{calendar_basis}, total => $entry->{total},
            day => $day, month => $month };
    }
    return { source => 'vnstat', sampled_at => $data->{sampled_at}, interfaces => \%interfaces };
}

sub vpn_openvpn { return openvpn_view($snapshot->{openvpn}, time()); }

sub network_traffic_volume { return _vnstat_view($snapshot->{traffic_volume}, time()); }

# Telemetry collects once a minute but normally flushes its RRD queue only
# every five minutes. Read only the fixed IPv4 gateway dataset; no flushes.
use constant GATEWAY_SAMPLE_MAX_AGE => 420;
use constant TRACEPATH_INTERVAL => 300;

sub _finite_number {
    my ($value, $maximum) = @_;
    return undef unless defined($value)
        && $value =~ /\A[0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]{1,3})?\z/;
    my $number = 0 + $value;
    return $number <= $maximum ? $number : undef;
}

sub _parse_gateway_rrd {
    my ($output, $now) = @_;
    my @lines = grep { /\S/ } split /\n/, $output;
    return undef unless @lines == 2;
    my @names = split ' ', $lines[0];
    return undef unless @names == 3 && join(' ', sort @names) eq 'latency loss stddev';
    return undef unless $lines[1] =~ /\A\s*([0-9]{1,12}):\s+(.*?)\s*\z/;
    my ($stamp, $values) = (0 + $1, $2);
    return undef if !$stamp || $stamp > $now;
    my @values = split ' ', $values;
    return undef unless @values == 3;
    my %raw;
    @raw{@names} = @values;
    my $latency = _finite_number($raw{latency}, 3600);
    my $stddev = _finite_number($raw{stddev}, 3600);
    my $loss = _finite_number($raw{loss}, 100);
    return {
        sampled_at => $stamp, age_seconds => $now - $stamp,
        stale => $now - $stamp > GATEWAY_SAMPLE_MAX_AGE ? JSON::PP::true : JSON::PP::false,
        latency_ms => defined($latency) ? 1000 * $latency : undef,
        stddev_ms => defined($stddev) ? 1000 * $stddev : undef,
        loss_percent => $loss,
    };
}

sub _gateway_telemetry {
    my ($now) = @_;
    my $rrd = $ENV{IPFIRE_API_GATEWAY_RRD_FILE} // '/var/lib/telemetry/legacy-gateway-latency4.rrd';
    my $tool = $ENV{IPFIRE_API_RRDTOOL_FILE} // '/usr/bin/rrdtool';
    return undef unless -f $rrd && -x $tool;
    my ($output, $ok) = _command($tool, 'lastupdate', $rrd);
    return undef unless $ok;
    return _parse_gateway_rrd($output, $now);
}

# Optional administrator-provided literal IPv4 address beyond the gateway.
# This is not a client-provided probe target and no external address is
# selected automatically. The normal daemon reads the file without restart.
sub _tracepath_target {
    my $path = $ENV{IPFIRE_API_TRACEPATH_TARGET_FILE} // '/etc/sysconfig/ipfire-api-v2.tracepath-target';
    open my $file, '<', $path or return undef;
    my $target = <$file>;
    return undef unless defined($target) && length($target) <= 64 && !defined(<$file>);
    $target =~ s/\s+\z//;
    return undef unless $target =~ /\A[0-9.]+\z/;
    my $bytes = inet_pton(AF_INET, $target);
    return undef unless defined($bytes);
    my ($first, $second) = unpack('CC', $bytes);
    return undef if !$first || $first == 127 || $first >= 224 || ($first == 169 && $second == 254);
    return $target;
}

sub _parse_tracepath {
    my ($output, $gateway) = @_;
    return undef unless $output =~ /^\s*Too many hops:/m;
    my @rtt;
    for my $line (split /\n/, $output) {
        next unless $line =~ /\A\s*1:\s+(\S+)\s+([0-9]+(?:\.[0-9]+)?)ms(?:\s|\z)/;
        return undef unless $1 eq $gateway;
        my $ms = _finite_number($2, 60000);
        push @rtt, $ms if defined $ms;
    }
    return undef unless @rtt;
    my $sum = 0;
    $sum += $_ for @rtt;
    return { latency_ms => 0 + sprintf('%.3f', $sum / @rtt), reply_count => scalar @rtt };
}

sub _trace_gateway {
    my ($ip, $target, $context) = @_;
    my $gateway = $context->{gateway_ip};
    return undef if $target eq $gateway;
    # Confirm that routing to the configured target actually uses this RED
    # gateway, not a local subnet, another WAN, a VPN or an ambiguous route.
    my $routes = _ip_list($ip, 0, 'route', 'get', $target);
    return undef unless $routes && @$routes == 1;
    my $route = $routes->[0];
    return undef unless ($route->{dev} // '') eq $context->{wan_device}
        && (($route->{gateway} // '') eq $gateway
            || (!defined($route->{gateway}) && $context->{wan_device} =~ /\Appp[0-9]+\z/));
    my $tool = $ENV{IPFIRE_API_TRACEPATH_FILE} // '/usr/bin/tracepath';
    return undef unless -x $tool;
    # Some provider gateways suppress ICMP Echo replies but return ICMP Time
    # Exceeded for expired TTLs. UDP tracepath with one hop can measure their
    # RTT despite 100% Echo loss. Never mix that RTT with Telemetry's loss or
    # standard deviation: these are different probes, not internet status.
    my ($output, $ok, $status) = _command_timeout('5', $tool, '-4', '-n', '-m', '1', $target);
    # An intentional hop limit may exit nonzero. Reject killed/timed-out
    # commands and any result from a different first hop.
    return undef unless defined($status) && ($status == 0 || $status == 256);
    return _parse_tracepath($output, $gateway);
}

sub _gateway_latency_sample {
    my ($ip, $previous, $now, $monotonic) = @_;
    my $context = red_gateway_context();
    my $gateway = $context->{gateway_ip};
    my $telemetry = _gateway_telemetry($now);
    my $result = { gateway_ip => $gateway, method => undef, latency_ms => undef,
        sampled_at => undef, telemetry => $telemetry, tracepath => undef };
    my $attempt = $previous;
    return ($result, $attempt) unless defined($gateway) && $telemetry
        && !$telemetry->{stale} && $telemetry->{sampled_at} >= $context->{connected_since};
    if (defined($telemetry->{loss_percent}) && $telemetry->{loss_percent} < 100
            && defined($telemetry->{latency_ms})) {
        @$result{qw(method latency_ms sampled_at)} =
            ('telemetry', $telemetry->{latency_ms}, $telemetry->{sampled_at});
    } elsif (defined($telemetry->{loss_percent}) && $telemetry->{loss_percent} == 100) {
        my $target = _tracepath_target();
        return ($result, $attempt) unless defined($target);
        my $key = join('|', $gateway, $context->{wan_device}, $context->{connected_since}, $target);
        if (!$attempt || $attempt->{key} ne $key || $monotonic - $attempt->{monotonic} >= TRACEPATH_INTERVAL) {
            my $measurement = _trace_gateway($ip, $target, $context);
            $attempt = { key => $key, monotonic => $monotonic, data => {
                target_ip => $target, gateway_ip => $gateway, sampled_at => $now,
                latency_ms => undef, reply_count => undef,
                status => $measurement ? 'measured' : 'unavailable',
                %{ $measurement // {} },
            } };
        }
        $result->{tracepath} = $attempt->{data};
        if (defined($attempt->{data}{latency_ms})) {
            @$result{qw(method latency_ms sampled_at)} =
                ('tracepath', $attempt->{data}{latency_ms}, $attempt->{data}{sampled_at});
        }
    }
    return ($result, $attempt);
}

sub network_gateway_latency {
    my $data = $snapshot->{gateway_latency} // { gateway_ip => undef, method => undef,
        latency_ms => undef, sampled_at => undef, telemetry => undef, tracepath => undef };
    my $now = time();
    my %result = %$data;
    # Compute ages on reads too; a failed background worker cannot leave
    # an old valid RTT masquerading as current indefinitely.
    for my $source (qw(telemetry tracepath)) {
        next unless $data->{$source};
        my %sample = %{$data->{$source}};
        $sample{age_seconds} = $now - $sample{sampled_at};
        $sample{stale} = ($sample{age_seconds} < 0 || $sample{age_seconds} > GATEWAY_SAMPLE_MAX_AGE)
            ? JSON::PP::true : JSON::PP::false;
        $result{$source} = \%sample;
    }
    my $context = red_gateway_context();
    if (defined($result{sampled_at}) && (!defined($context->{gateway_ip})
            || $context->{gateway_ip} ne ($result{gateway_ip} // '')
            || $result{sampled_at} < $context->{connected_since}
            || $now < $result{sampled_at} || $now - $result{sampled_at} > GATEWAY_SAMPLE_MAX_AGE
            || ($result{method} eq 'tracepath' && $result{telemetry}{stale}))) {
        @result{qw(method latency_ms sampled_at)} = (undef, undef, undef);
    }
    $result{gateway_ip} = $context->{gateway_ip};
    return \%result;
}

# GNU df reports byte and inode statistics in a single sample. Keep the
# normal local-filesystem inventory (no remote mounts or dummy filesystems).
sub _parse_filesystems {
    my ($output) = @_;
    my @lines = split /\n/, $output;
    return undef unless @lines && shift(@lines) =~ /\AFilesystem\s+Type\s+/;
    my %mounts;
    for my $line (@lines) {
        next unless length $line;
        my ($source, $type, $total, $used, $available, $percent,
            $itotal, $iused, $ifree, $ipercent, $target) = $line =~
            /\A(.+?)\s+(\S+)\s+([0-9]+|-)\s+([0-9]+|-)\s+(-?[0-9]+|-)\s+([0-9]+%|-)\s+([0-9]+|-)\s+([0-9]+|-)\s+(-?[0-9]+|-)\s+([0-9]+%|-)\s+(\/.*)\z/;
        return undef unless defined $target;
        my @usage = map { $_ eq '-' ? undef : 0 + $_ } ($total, $used, $available);
        my @inodes = map { $_ eq '-' ? undef : 0 + $_ } ($itotal, $iused, $ifree);
        my %space;
        @space{qw(total used available use_percent)} =
            (@usage, $percent eq '-' ? undef : 0 + substr($percent, 0, -1));
        my %inode;
        # Filesystems without a fixed inode inventory (e.g. FAT) report
        # zeros and no percentage. Do not present these as a real capacity.
        @inode{qw(total used available use_percent)} =
            ($ipercent eq '-' && defined($inodes[0]) && $inodes[0] == 0
                ? (undef, undef, undef, undef)
                : (@inodes, $ipercent eq '-' ? undef : 0 + substr($ipercent, 0, -1)));
        $mounts{$target} = { source => $source, filesystem_type => $type,
            %space, inodes => \%inode };
    }
    return \%mounts;
}

sub _filesystems {
    my $df = $ENV{IPFIRE_API_DF_FILE} // '/bin/df';
    return undef unless -x $df;
    local $ENV{LC_ALL} = 'C';
    my ($output, $ok) = _command($df, '-l', '-B1',
        '--output=source,fstype,size,used,avail,pcent,itotal,iused,iavail,ipcent,target');
    return undef unless defined($output) && $ok;
    return _parse_filesystems($output);
}

sub _ip_list {
    my ($ip, $optional_table, @args) = @_;
    my ($output, $ok) = _command($ip, '-4', '-j', @args);
    return undef unless defined $output;
    return [] if $optional_table && $output =~ /^Error: ipv4: FIB table does not exist\.\r?$/m;
    return undef unless $ok;
    my $rows = eval { decode_json($output) };
    return ref($rows) eq 'ARRAY' && !(grep { ref($_) ne 'HASH' } @$rows) ? $rows : undef;
}

sub _ipv4_addresses {
    my ($ip) = @_;
    my $rows = _ip_list($ip, 0, 'address', 'show');
    return undef unless defined $rows;
    my %interfaces;
    for my $row (@$rows) {
        my $device = $row->{ifname};
        next unless defined($device) && !ref($device) && length($device);
        my $info = $row->{addr_info};
        if (ref($info) ne 'ARRAY') {
            $interfaces{$device} = undef;
            next;
        }
        my @addresses;
        for my $addr (@$info) {
            next unless ref($addr) eq 'HASH' && ($addr->{family} // '') eq 'inet'
                && defined($addr->{local}) && !ref($addr->{local}) && defined inet_pton(AF_INET, $addr->{local})
                && defined($addr->{prefixlen}) && !ref($addr->{prefixlen})
                && $addr->{prefixlen} =~ /\A[0-9]+\z/ && $addr->{prefixlen} <= 32;
            push @addresses, { address => $addr->{local}, prefix_length => 0 + $addr->{prefixlen} };
        }
        $interfaces{$device} = \@addresses;
    }
    return \%interfaces;
}

sub _neighbors {
    my ($ip) = @_;
    my $rows = _ip_list($ip, 0, 'neigh', 'show');
    return undef unless defined $rows;
    my @neighbors;
    for my $row (@$rows) {
        next unless defined($row->{dst}) && defined inet_pton(AF_INET, $row->{dst});
        my $state = ref($row->{state}) eq 'ARRAY' ? join(' ', @{$row->{state}}) : $row->{state};
        push @neighbors, { address => $row->{dst}, device => $row->{dev},
            mac_address => defined($row->{lladdr}) ? lc($row->{lladdr}) : undef,
            state => lc($state // 'unknown') };
    }
    return \@neighbors;
}

sub _routes {
    my ($ip, $table) = @_;
    my $rows = _ip_list($ip, $table eq '220', 'route', 'show', 'table', $table);
    return undef unless defined $rows;
    my @routes;
    for my $row (@$rows) {
        my %route = (
            type => $row->{type} // 'unicast', destination => $row->{dst} // 'default',
            via => $row->{gateway} // $row->{via}, device => $row->{dev},
            protocol => $row->{protocol}, scope => $row->{scope}, source => $row->{prefsrc},
            metric => $row->{metric}, table => $table eq '220' ? 220 : 'main',
            # Keep the flags reported by iproute2 (e.g. linkdown, onlink).
            # An absent flag list is unknown, not proof of an active link.
            flags => ref($row->{flags}) eq 'ARRAY'
                && !(grep { !defined($_) || ref($_) } @{$row->{flags}})
                ? $row->{flags} : undef,
        );
        # Keep the kernel's next-hop details for multipath routes.
        $route{nexthops} = $row->{nexthops} if ref($row->{nexthops}) eq 'ARRAY';
        push @routes, \%route;
    }
    return \@routes;
}

sub poll_diagnostics {
    my ($now) = @_;
    if ($job) {
        return $job->{next_poll} if $now < $job->{next_poll};
        my $done = waitpid($job->{pid}, WNOHANG);
        return $job->{next_poll} = $now + 0.25
            if $done == 0 || ($done == -1 && $! == EINTR);
        if ($done > 0 && $? == 0 && seek($job->{output}, 0, 0)) {
            my $size = read($job->{output}, my $json, 1_048_577);
            my $data = $size && $size <= 1_048_576 ? eval { decode_json($json) } : undef;
            $snapshot = $data if ref($data) eq 'HASH';
        }
        $job = undef;
    }
    return $next_sample if $now < $next_sample;
    $next_sample = $now + 30;
    my $output = eval { File::Temp->new(UNLINK => 1) };
    my $pid = $output ? fork() : undef;
    return $next_sample unless defined $pid;
    if ($pid == 0) {
        $SIG{TERM} = $SIG{INT} = 'DEFAULT';
        open STDERR, '>', '/dev/null' or POSIX::_exit(1);
        if (opendir(my $fds, '/proc/self/fd')) {
            my @inherited = grep { /\A[0-9]+\z/ && $_ > 2
                && $_ != fileno($output) && $_ != fileno($fds) } readdir($fds);
            closedir $fds;
            POSIX::close($_) for @inherited;
        }
        local $ENV{LC_ALL} = 'C';
        my $ip = $ENV{IPFIRE_API_IP_FILE} // '/sbin/ip';
        my $data = {
            neighbors => _neighbors($ip), routes => _routes($ip, 'main'),
            ipsec_routes => _routes($ip, '220'), certificates => certificate_status(),
            filesystems => _filesystems(), ipv4_addresses => _ipv4_addresses($ip),
            conntrack_breakdown => _conntrack_breakdown(time()),
            traffic_volume => _vnstat_sample(time()),
            openvpn => openvpn_sample(time()),
        };
        ($data->{gateway_latency}, $data->{gateway_latency_attempt}) =
            _gateway_latency_sample($ip, $snapshot->{gateway_latency_attempt}, time(), $now);
        print {$output} encode_json($data);
        POSIX::_exit(close($output) ? 0 : 1);
    }
    $job = { pid => $pid, output => $output, next_poll => $now + 0.25 };
    return $job->{next_poll};
}

sub stop_diagnostics {
    return unless $job;
    my $pid = $job->{pid};
    kill 'TERM', $pid if waitpid($pid, WNOHANG) == 0;
    $job = undef;
}

1;
