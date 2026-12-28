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
use POSIX qw(WNOHANG);
use Socket qw(AF_INET inet_pton);

use IPFire::API::Certificates qw(certificate_status);

our @EXPORT_OK = qw(network_neighbors network_routes network_conntrack certificates_status filesystem_snapshot ipv4_addresses_snapshot poll_diagnostics stop_diagnostics);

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
    return {
        count => _conntrack_counter("$directory/nf_conntrack_count"),
        limit => _conntrack_counter("$directory/nf_conntrack_max"),
    };
}

sub certificates_status {
    return $snapshot->{certificates} // { apache => { status => 'unavailable' }, openvpn => { clients => undef } };
}

sub _command {
    return unless -x '/usr/bin/timeout';
    my $pid = open my $reader, '-|';
    return unless defined $pid;
    if ($pid == 0) {
        open STDERR, '>&', \*STDOUT or POSIX::_exit(1);
        exec '/usr/bin/timeout', '-k', '0.5', '1', @_ or POSIX::_exit(1);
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
    return unless defined($size) && length($output) <= 262144;
    return ($output, $ok);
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
        };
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
