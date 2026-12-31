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


package IPFire::API::OpenVPN;

use strict;
use warnings;
use Exporter 'import';
use Errno qw(ENOENT);
use IO::Socket::UNIX;
use JSON::PP ();
use Socket qw(SOCK_STREAM AF_INET AF_INET6 inet_pton);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC alarm);

our @EXPORT_OK = qw(openvpn_sample openvpn_view);
use constant MAX_FILE => 262144;
use constant MAX_AGE => 90;

# All paths are fixed by IPFire or by daemon-local test configuration.
# No client request can select a file or send management commands.
sub _read_file {
    my ($path) = @_;
    return undef unless -f $path && open my $fh, '<', $path;
    my $length = read($fh, my $data, MAX_FILE + 1);
    return undef unless defined($length) && $length <= MAX_FILE && close($fh);
    return $data;
}

sub _running {
    my ($run, $proc, $name) = @_;
    return undef unless -d $run && -d $proc;
    my $path = "$run/$name.pid";
    unless (open my $fh, '<', $path) {
        return $! == ENOENT ? JSON::PP::false : undef;
    } else {
        my $n = read($fh, my $pid, 64);
        close $fh;
        return undef unless defined($n) && $pid =~ /\A\s*([1-9][0-9]{0,9})\s*\z/;
        $pid = $1;
        unless (open my $stat, '<', "$proc/$pid/stat") {
            return $! == ENOENT ? JSON::PP::false : undef;
        } else {
            my $line = <$stat>;
            my ($comm, $state) = ($line // '') =~ /\A[0-9]+ \((.*)\) ([A-Z]) /;
            return undef unless defined $state;
            return $comm eq 'openvpn' && $state !~ /[ZX]/ ? JSON::PP::true : JSON::PP::false;
        }
    }
}

sub _uint {
    my ($value) = @_;
    return undef unless defined($value) && $value =~ /\A(?:0|[1-9][0-9]{0,18})\z/;
    return undef if length($value) == 19 && $value gt '9223372036854775807';
    return 0 + $value;
}

# IPFire sets status-version 3: tab separators, named columns and Unix
# timestamps. Parse the header rather than fixed indices; don't infer a
# missing/truncated snapshot to mean that nobody is connected.
sub _parse_roadwarrior {
    my ($raw, $now) = @_;
    return undef unless defined($raw) && length($raw) <= MAX_FILE && $raw =~ /(?:\A|\n)END\r?\n?\z/;
    my ($stamp, $header, $title);
    my @sessions;
    my @required = ('Common Name','Real Address','Virtual Address','Bytes Received',
        'Bytes Sent','Connected Since (time_t)');
    for my $line (split /\n/, $raw) {
        $line =~ s/\r\z//;
        my @fields = split /\t/, $line, -1;
        my $type = shift @fields;
        if ($type eq 'TITLE') {
            return undef if $title++ || !@fields || $fields[0] !~ /\AOpenVPN\b/;
        } elsif ($type eq 'TIME') {
            return undef if defined $stamp || @fields != 2;
            $stamp = _uint($fields[1]);
            return undef unless defined($stamp) && $stamp > 0;
        } elsif ($type eq 'HEADER' && ($fields[0] // '') eq 'CLIENT_LIST') {
            return undef if $header;
            shift @fields;
            my %index;
            for my $i (0 .. $#fields) {
                return undef if exists $index{$fields[$i]};
                $index{$fields[$i]} = $i;
            }
            return undef if grep { !exists $index{$_} } @required;
            $header = \%index;
        } elsif ($type eq 'CLIENT_LIST') {
            return undef unless $header && defined($stamp) && @sessions < 1024;
            return undef if @fields != scalar(keys %$header);
            my %row = map { $_ => $fields[$header->{$_}] } keys %$header;
            my ($rx, $tx, $since) = map { _uint($row{$_}) }
                ('Bytes Received','Bytes Sent','Connected Since (time_t)');
            return undef unless defined($rx) && defined($tx) && defined($since)
                && $since > 0 && $since <= $stamp;
            my $ipv4 = $row{'Virtual Address'};
            my $ipv6 = $row{'Virtual IPv6 Address'} // '';
            return undef if length($ipv4) && !defined inet_pton(AF_INET, $ipv4);
            return undef if length($ipv6) && !defined inet_pton(AF_INET6, $ipv6);
            my $common = $row{'Common Name'};
            my $remote = $row{'Real Address'};
            my $user = $row{'Username'} // '';
            my $cipher = $row{'Data Channel Cipher'} // '';
            return undef if !length($common) || length($common) > 256 || length($remote) > 256
                || length($user) > 256 || length($cipher) > 128;
            push @sessions, {
                common_name => $common, username => length($user) && $user ne 'UNDEF' ? $user : undef,
                virtual_ip => length($ipv4) ? $ipv4 : undef,
                virtual_ipv6 => length($ipv6) ? $ipv6 : undef,
                remote_address => length($remote) && $remote ne 'UNDEF' ? $remote : undef,
                rx_bytes => $rx, tx_bytes => $tx,
                connected_since => $since, duration_seconds => $stamp - $since,
                cipher => length($cipher) && $cipher ne 'UNDEF' ? $cipher : undef,
                client_id => _uint($row{'Client ID'}), peer_id => _uint($row{'Peer ID'}),
            };
        }
        # The routing table may contain several entries for one client; it
        # is deliberately not used to count sessions.
    }
    return undef unless $title && $header && defined($stamp) && $stamp <= $now + 5;
    return { status_at => $stamp, sessions => \@sessions };
}

sub _n2n_config {
    my ($raw) = @_;
    return undef unless defined $raw;
    my @tunnels;
    my %names;
    for my $line (split /\n/, $raw) {
        $line =~ s/\r\z//;
        next if $line =~ /\A\s*(?:#.*)?\z/;
        my ($id,$enabled,$name,undef,$type) = split /,/, $line, 6;
        return undef unless defined($type) && $id =~ /\A[0-9]+\z/;
        next unless $type eq 'net';
        return undef unless $name =~ /\A[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\z/
            && $enabled =~ /\A(?:on|off)\z/ && !$names{$name}++;
        push @tunnels, { name => $name, enabled => $enabled eq 'on' ? JSON::PP::true : JSON::PP::false };
        return undef if @tunnels > 1024;
    }
    return [sort { $a->{name} cmp $b->{name} } @tunnels];
}

sub _n2n_state {
    my ($raw) = @_;
    return 'unknown' unless defined($raw) && $raw =~ /(?:\A|\n)END\r?\n/;
    my @states = $raw =~ /^\d+,([A-Z_]+),/mg;
    return 'unknown' unless @states;
    # Like IPFire's OpenVPN::n2n_status, preserve an established tunnel
    # during renegotiation. A truncated history cannot prove connectivity.
    my $connected;
    for my $state (@states) {
        $connected = 1 if $state eq 'CONNECTED';
        $connected = 0 if $state =~ /\A(?:CONNECTING|RECONNECTING|EXITING)\z/;
    }
    return defined($connected) ? ($connected ? 'connected' : 'disconnected') : 'unknown';
}

sub _management_state {
    my ($path, $budget) = @_;
    return 'unknown' unless $budget > 0 && -S $path;
    my $raw;
    # Only the read-only OpenVPN management command used by the IPFire
    # WebUI. Bound the total diagnostic work, even with multiple tunnels.
    {
        local $SIG{ALRM} = sub { die "timeout\n" };
        eval {
            alarm($budget);
            my $sock = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $path)
                or die "connect\n";
            syswrite($sock, "state all\n") == 10 or die "write\n";
            my $output = '';
            while (length($output) <= 65536) {
                my $n = sysread($sock, my $part, 4096);
                die "read\n" unless $n;
                $output .= $part;
                last if $output =~ /(?:\A|\n)(?:END|ERROR:[^\n]*)\r?\n/;
            }
            $raw = $output if length($output) <= 65536;
        };
        alarm(0);
    }
    return _n2n_state($raw);
}

sub openvpn_sample {
    my ($now) = @_;
    my $run = $ENV{IPFIRE_API_PID_DIRECTORY} // '/var/run';
    my $proc = $ENV{IPFIRE_API_PROC_DIRECTORY} // '/proc';
    my $dir = $ENV{IPFIRE_API_OPENVPN_DIRECTORY} // '/var/ipfire/ovpn';
    my $running = _running($run, $proc, 'openvpn-rw');
    my $rw = { server_running => $running, status_at => undef, sessions => undef };
    if (defined($running) && !$running) {
        $rw->{sessions} = [];
    } elsif ($running) {
        my $data = _parse_roadwarrior(_read_file("$run/openvpn-rw.log"), $now);
        %$rw = (%$rw, %$data) if $data;
    }
    my $tunnels = _n2n_config(_read_file("$dir/ovpnconfig"));
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + 3;
    for my $tunnel (@{$tunnels // []}) {
        my $name = $tunnel->{name};
        my $alive = _running($run, $proc, "${name}n2n");
        $tunnel->{running} = $alive;
        $tunnel->{status} = !$tunnel->{enabled} ? 'disabled'
            : !defined($alive) ? 'unknown' : !$alive ? 'disconnected'
            : _management_state("$run/openvpn/$name-n2n.sock", $deadline - clock_gettime(CLOCK_MONOTONIC));
    }
    return { sampled_at => $now, roadwarrior => $rw, net_to_net => $tunnels };
}

sub openvpn_view {
    my ($sample, $now) = @_;
    return { sampled_at => undef, roadwarrior => { server_running => undef,
        status_at => undef, active_sessions => undef, sessions => undef }, net_to_net => undef }
        unless $sample && $now >= $sample->{sampled_at} && $now - $sample->{sampled_at} <= MAX_AGE;
    my $rw = { %{$sample->{roadwarrior}} };
    if ($rw->{server_running} && (!defined($rw->{status_at}) || $now < $rw->{status_at}
            || $now - $rw->{status_at} > MAX_AGE)) {
        $rw->{sessions} = undef;
    }
    $rw->{active_sessions} = defined($rw->{sessions}) ? scalar @{$rw->{sessions}} : undef;
    return { %$sample, roadwarrior => $rw };
}

1;
