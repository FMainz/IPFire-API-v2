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

package IPFire::API::Red;

use strict;
use warnings;

use Errno qw(ENOENT EINTR);
use Exporter 'import';
use File::Temp;
use POSIX qw(WNOHANG);
use Socket qw(AF_INET inet_pton inet_ntop);
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);

our @EXPORT_OK = qw(red_status red_gateway_context poll_red_hostname stop_red_hostname);

my $lookup;
my $lookup_ip;
my $hostname;
my $lookup_expires = 0;

sub red_status {
    my $directory = $ENV{IPFIRE_API_RED_DIRECTORY} // '/var/ipfire/red';
    my @active = stat "$directory/active";
    my $status = @active ? 'connected' : 'unknown';
    if (!@active && $! == ENOENT && -d $directory) {
        $status = -e "$directory/keepconnected" && _pppd_running() ? 'connecting' : 'disconnected';
    }
    my $since = $active[9];
    my $now = time();
    my $duration = defined($since) && $now > $since ? $now - $since : 0;
    my $address;
    if (@active && open my $file, '<', "$directory/local-ipaddress") {
        $address = <$file>;
        $address =~ s/\s+\z// if defined $address;
        $address = undef unless defined($address) && defined inet_pton(AF_INET, $address);
    }

    my $gateway = _gateway_context($directory, $since);
    return {
        status => $status,
        connected_since => $since,
        duration => $duration,
        duration_text => _duration_text($duration),
        profile => _ppp_profile(),
        external_ip => $address,
        wan_device => $gateway->{wan_device},
        gateway_ip => $gateway->{gateway_ip},
        external_hostname => defined($address) ? _external_hostname($address) : undef,
        dyndns_names => _dyndns_names(),
    };
}

# IPFire's ddns.cgi stores provider, host, domain, proxy, wildcard,
# login, password/token, enabled and optional server in comma-separated
# rows. Only the enabled names are allowed into the API response.
# This is configuration, not a DNS resolution or synchronization check.
sub _dyndns_names {
    my $path = $ENV{IPFIRE_API_DDNS_FILE} // '/var/ipfire/ddns/config';
    open my $file, '<', $path or return undef;
    my %names;
    while (my $line = <$file>) {
        $line =~ s/\r?\n\z//;
        next if $line =~ /\A\s*(?:#|\z)/;
        my @fields = split /,/, $line, -1;
        next unless (@fields == 8 || @fields == 9) && $fields[7] eq 'on';
        my ($provider, $host, $domain) = @fields[0, 1, 2];
        next unless length($provider) && length($host);
        # Namecheap uses @ for the zone apex. Wildcard names remain
        # distinguishable from ordinary configured hosts.
        my $wildcard = $host eq '*';
        my $apex = $host eq '@' && $provider eq 'namecheap.com';
        next if ($wildcard || $apex) && !length($domain);
        my $name = $wildcard || $apex ? $domain
            : length($domain) ? "$host.$domain" : $host;
        $name =~ s/\.\z//;
        next unless length($name) && length($name) <= 253 - ($wildcard ? 2 : 0);
        my @labels = split /\./, $name, -1;
        next if grep { !/\A[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\z/ } @labels;
        $names{lc(($wildcard ? '*.' : '') . $name)} = 1;
    }
    return undef unless close $file;
    return [sort keys %names];
}

# Also used by background diagnostics without triggering a reverse DNS lookup.
sub red_gateway_context {
    my $directory = $ENV{IPFIRE_API_RED_DIRECTORY} // '/var/ipfire/red';
    my @active = stat "$directory/active";
    return _gateway_context($directory, $active[9]);
}

sub _gateway_context {
    my ($directory, $since) = @_;
    my $device = defined($since) ? _read_line("$directory/iface") : undef;
    $device = undef unless defined($device) && $device =~ /\A[A-Za-z0-9_.:-]+\z/
        && $device !~ /\A\.{1,2}\z/;
    return {
        connected_since => $since,
        wan_device => $device,
        gateway_ip => defined($device) ? _gateway_ip($device, $directory) : undef,
    };
}

sub _read_line {
    my ($path) = @_;
    open my $file, '<', $path or return undef;
    my $line = <$file>;
    return undef unless defined $line;
    $line =~ s/\s+\z//;
    return length($line) ? $line : undef;
}

# Read the current IPv4 main routing table, not a possibly stale configured
# gateway or another interface's default route. A PPP on-link default may
# use IPFire's current remote-ipaddress (the point-to-point peer).
sub _gateway_ip {
    my ($device, $directory) = @_;
    my $path = $ENV{IPFIRE_API_IPV4_ROUTE_FILE} // '/proc/net/route';
    open my $file, '<', $path or return undef;
    my $header = <$file>;
    return undef unless defined($header) && $header =~ /\AIface\s+Destination\s+Gateway\s+Flags\s+/;
    my %best;
    my $lowest;
    while (my $line = <$file>) {
        my @fields = split ' ', $line;
        next unless @fields >= 8 && $fields[0] eq $device
            && $fields[1] eq '00000000' && $fields[7] eq '00000000'
            && $fields[2] =~ /\A[0-9a-f]{8}\z/i && $fields[3] =~ /\A[0-9a-f]{1,8}\z/i
            && $fields[6] =~ /\A[0-9]+\z/;
        my $flags = hex $fields[3];
        next unless ($flags & 1) && !($flags & 0x200);
        my $metric = 0 + $fields[6];
        next if defined($lowest) && $metric > $lowest;
        if (!defined($lowest) || $metric < $lowest) {
            %best = ();
            $lowest = $metric;
        }
        my $gateway;
        if (($flags & 2) && hex($fields[2])) {
            # /proc/net/route represents the network-order IPv4 bytes as
            # a native-endian 32-bit integer.
            $gateway = inet_ntop(AF_INET, pack('L', hex($fields[2])));
        } elsif (!hex($fields[2]) && $device =~ /\Appp[0-9]+\z/) {
            my $peer = _read_line("$directory/remote-ipaddress");
            $gateway = $peer if defined($peer) && $peer ne '0.0.0.0' && defined inet_pton(AF_INET, $peer);
        }
        $best{$gateway // ''} = 1;
    }
    # An equal-priority set of different next hops is ambiguous.
    return undef unless keys(%best) == 1;
    my ($gateway) = keys %best;
    return length($gateway) ? $gateway : undef;
}

sub _ppp_profile {
    my $path = $ENV{IPFIRE_API_PPP_SETTINGS_FILE} // '/var/ipfire/ppp/settings';
    return undef unless open my $file, '<', $path;
    my $profile;
    while (my $line = <$file>) {
        next unless $line =~ /\A\s*PROFILENAME\s*=\s*(.*?)\s*\z/;
        $profile = $1;
        $profile =~ s/\A'(.*)'\z/$1/;
    }
    return defined($profile) && length($profile) ? $profile : undef;
}

sub _pppd_running {
    my $proc = $ENV{IPFIRE_API_PROC_DIRECTORY} // '/proc';
    return 0 unless opendir(my $dir, $proc);
    while (defined(my $pid = readdir $dir)) {
        next unless $pid =~ /\A[0-9]+\z/ && open my $file, '<', "$proc/$pid/stat";
        my $stat = <$file>;
        return 1 if defined($stat) && $stat =~ /\A[0-9]+ \(pppd\) [^ZX]\s/;
    }
    return 0;
}

sub _duration_text {
    my ($duration) = @_;
    my @parts;
    for my $unit ([86400, 'd'], [3600, 'h'], [60, 'm'], [1, 's']) {
        my ($seconds, $suffix) = @$unit;
        my $count = int($duration / $seconds);
        push @parts, "$count$suffix" if $count;
        $duration %= $seconds;
    }
    return join ' ', @parts;
}

sub _external_hostname {
    my ($address) = @_;
    if (!defined($lookup_ip) || $address ne $lookup_ip) {
        ($lookup_ip, $hostname, $lookup_expires) = ($address, undef, 0);
    }
    my $now = clock_gettime(CLOCK_MONOTONIC);
    return $hostname if $lookup || $now < $lookup_expires;
    $lookup_expires = $now + 300;

    return $hostname unless -x '/usr/bin/timeout';
    my $resolver = $ENV{IPFIRE_API_RED_RESOLVER_FILE};
    my @command = defined($resolver) ? ($resolver, $address) : ($^X, '-MSocket=AF_INET,inet_pton', '-e', '
        my $name = gethostbyaddr(inet_pton(AF_INET, $ARGV[0]), AF_INET);
        print "$name\n" if defined $name;
    ', $address);
    my $output = eval { File::Temp->new(UNLINK => 1) };
    my $pid = $output ? fork() : undef;
    return $hostname unless defined $pid;
    if ($pid == 0) {
        $SIG{INT} = $SIG{TERM} = 'DEFAULT';
        open STDOUT, '>&', $output or POSIX::_exit(1);
        open STDERR, '>', '/dev/null' or POSIX::_exit(1);
        exec '/usr/bin/timeout', '-k', '1', '2', @command or POSIX::_exit(1);
    }
    $lookup = { pid => $pid, output => $output, ip => $address, next_poll => $now + 0.25 };
    return $hostname;
}

sub poll_red_hostname {
    my ($now) = @_;
    return unless $lookup;
    return $lookup->{next_poll} if $now < $lookup->{next_poll};
    my $done = waitpid($lookup->{pid}, WNOHANG);
    return $lookup->{next_poll} = $now + 0.25
        if $done == 0 || ($done == -1 && $! == EINTR);
    if ($lookup->{ip} eq $lookup_ip) {
        $hostname = undef;
        if ($done > 0 && $? == 0 && seek($lookup->{output}, 0, 0)) {
            my $size = read($lookup->{output}, my $result, 4097);
            if ($size && $size <= 4096 && $result =~ /\A([A-Za-z0-9_.-]+)\r?\n?\z/) {
                $hostname = $1;
            }
        }
    }
    $lookup = undef;
    return;
}

sub stop_red_hostname {
    return unless $lookup;
    my $pid = $lookup->{pid};
    kill 'TERM', $pid if waitpid($pid, WNOHANG) == 0;
    $lookup = undef;
}

1;
