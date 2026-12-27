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

package IPFire::API::Services;

use strict;
use warnings;

use Errno qw(ENOENT EINTR);
use Exporter 'import';
use File::Temp;
use JSON::PP qw(encode_json decode_json);
use POSIX qw(WNOHANG);

use IPFire::API::Pakfire qw(installed_packages);

our @EXPORT_OK = qw(services_status addons_status poll_addons stop_addons);

my %process_names = (
    dhcp => 'dhcpd', web_server => 'httpd', cron => 'fcron',
    dns_resolver => 'kresd', logging => 'syslogd', ntp => 'ntpd',
    ssh => 'sshd', vpn => 'charon', web_proxy => 'squid', lldp => 'lldpd',
);
my %pidfiles = (
    ips => ['suricata.pid', 'suricata'],
    ovpn_roadwarrior => ['openvpn-rw.pid', 'openvpn'],
    dbus => ['dbus/pid', 'dbus-daemon'],
);
my $addons;
my $job;
my $next_sample = 0;

sub _running_process {
    my ($proc, $pid) = @_;
    return undef unless open my $file, '<', "$proc/$pid/stat";
    my $stat = <$file>;
    my ($name, $state) = defined($stat) ? $stat =~ /\A[0-9]+ \((.*)\) ([A-Z]) / : ();
    return defined($state) && $state !~ /[ZX]/ ? $name : undef;
}

sub _process_matches {
    my ($actual, $expected) = @_;
    return defined($actual) && (!defined($expected) || $actual eq $expected
        || ($expected eq 'suricata' && $actual eq 'Suricata-Main'));
}

sub _rss_bytes {
    my ($proc, $expected, @pids) = @_;
    my $total = 0;
    my %seen;
    for my $pid (@pids) {
        return undef unless defined($pid) && $pid =~ /\A[1-9][0-9]*\z/;
        next if $seen{$pid}++;
        my $name = _running_process($proc, $pid);
        return undef unless _process_matches($name, $expected);
        return undef unless open my $status, '<', "$proc/$pid/status";
        my ($actual, $rss);
        while (my $line = <$status>) {
            $actual = $1 if $line =~ /\AName:\s*(.*?)\s*\z/;
            if ($line =~ /\AVmRSS:\s+([0-9]+)\s+kB\s*\z/) {
                $rss = 0 + $1;
                last;
            }
        }
        # Do not silently report a partial total if a process goes away, a PID is
        # reused or its resident memory is unavailable during the sample.
        return undef unless defined($actual) && $actual eq $name && defined($rss);
        $total += $rss * 1024;
    }
    return $total;
}

sub services_status {
    my $proc = $ENV{IPFIRE_API_PROC_DIRECTORY} // '/proc';
    my $run = $ENV{IPFIRE_API_PID_DIRECTORY} // '/var/run';
    return { services => undef, rss_bytes => undef } unless opendir(my $dir, $proc);
    my %running;
    my %wanted = map { $_ => 1 } values %process_names;
    while (defined(my $pid = readdir $dir)) {
        next unless $pid =~ /\A[1-9][0-9]*\z/;
        my $name = _running_process($proc, $pid);
        push @{$running{$name}}, $pid if defined($name) && $wanted{$name};
    }
    closedir $dir;
    my (%services, %rss);
    for my $service (keys %process_names) {
        my $expected = $process_names{$service};
        my @pids = @{$running{$expected} // []};
        $services{$service} = @pids ? JSON::PP::true : JSON::PP::false;
        $rss{$service} = _rss_bytes($proc, $expected, @pids);
    }
    for my $service (keys %pidfiles) {
        my ($path, $expected) = @{$pidfiles{$service}};
        if (open my $file, '<', "$run/$path") {
            my @pids;
            while (my $line = <$file>) {
                my ($pid) = $line =~ /\A\s*([1-9][0-9]*)\s*\z/;
                push @pids, $pid if defined($pid) && _process_matches(_running_process($proc, $pid), $expected);
            }
            $services{$service} = @pids ? JSON::PP::true : JSON::PP::false;
            $rss{$service} = _rss_bytes($proc, $expected, @pids);
        } else {
            my $missing = $! == ENOENT;
            $services{$service} = $missing ? JSON::PP::false : undef;
            $rss{$service} = $missing ? 0 : undef;
        }
    }
    return { services => \%services, rss_bytes => \%rss };
}

sub addons_status { return { addons => $addons }; }

sub _addon_sample {
    my $installed = installed_packages();
    return undef unless defined $installed;
    my %installed_addons;
    my $proc = $ENV{IPFIRE_API_PROC_DIRECTORY} // '/proc';
    for my $package (sort keys %$installed) {
        my $metadata = $installed->{$package};
        next unless defined $metadata;
        my (%services, %rss, %autostart);
        for my $service (split ' ', $metadata->{Services} // '') {
            next unless $service =~ /\A[A-Za-z0-9][A-Za-z0-9_.+-]*\z/;
            next if exists $services{$service};
            ($services{$service}, $rss{$service}) = _addon_status_metrics(_addon_control_output($package, 'status', $service), $proc);
            $autostart{$service} = _addon_boot_status(_addon_control_output($package, 'boot-status', $service));
        }
        my $running = grep { $_ } values %services;
        my $unknown = !keys(%services) || grep { !defined($_) } values %services;
        my $release = $metadata->{Release};
        $installed_addons{$package} = {
            version => $metadata->{ProgVersion},
            release => defined($release) && $release =~ /\A[0-9]+\z/ ? 0 + $release : undef,
            services => \%services,
            rss_bytes => \%rss,
            autostart => \%autostart,
            running => $running ? JSON::PP::true : $unknown ? undef : JSON::PP::false,
        };
    }
    if (exists $installed_addons{apcupsd}) {
        $installed_addons{apcupsd}{ups} = _apcupsd();
    }
    return \%installed_addons;
}

sub _addon_control_output {
    my ($package, $action, $service) = @_;
    # Only the two read-only actions used by the IPFire WebGUI are permitted.
    return undef unless $action eq 'status' || $action eq 'boot-status';
    return undef unless $package =~ /\A[A-Za-z0-9][A-Za-z0-9_.+-]*\z/
        && $service =~ /\A[A-Za-z0-9][A-Za-z0-9_.+-]*\z/;
    my $control = $ENV{IPFIRE_API_ADDONCTRL_FILE} // '/usr/local/bin/addonctrl';
    return undef unless -x $control && -x '/usr/bin/timeout';
    return undef unless open my $output, '-|', '/usr/bin/timeout', '-k', '1', '2',
        $control, $package, $action, $service;
    my $size = read($output, my $status, 8193);
    close $output; # Stopped services can have a nonzero exit status.
    return undef unless $size && $size <= 8192;
    $status =~ s/\e\[[0-?]*[ -\/]*[@-~]//g; # Strip terminal formatting, not PID digits.
    return $status;
}

sub _addon_status_metrics {
    my ($status, $proc) = @_;
    return (undef, undef) unless defined $status;
    return (JSON::PP::false, 0) if $status =~ /\bis not running\b/i;
    return (undef, undef) unless $status =~ /\bis running\b/i;
    my @pids;
    for my $line (split /\n/, $status) {
        next unless $line =~ /\bis running\b/i;
        # Do not mistake unrelated numbers (ports, versions, timestamps) for
        # PIDs. IPFire statusproc reports "is running with Process ID(s) 123.".
        my ($ids) = $line =~ /\bis running(?:\s+with)?\s+(?:Process\s+ID(?:\(s\)|s)?|PID(?:\(s\)|s)?)\s*[:=]?\s*([1-9][0-9]*(?:[ \t]+[1-9][0-9]*)*)[ \t]*\.?\s*\z/i;
        return (JSON::PP::true, undef) unless defined $ids;
        push @pids, split ' ', $ids;
    }
    return (JSON::PP::true, @pids ? _rss_bytes($proc, undef, @pids) : undef);
}

sub _addon_boot_status {
    my ($status) = @_;
    return undef unless defined $status;
    my $enabled = $status =~ /\benabled on boot\b/i;
    my $disabled = $status =~ /\bdisabled on boot\b/i;
    return undef if $enabled == $disabled;
    return $enabled ? JSON::PP::true : JSON::PP::false;
}

sub _apcupsd {
    my $unavailable = { status => 'unavailable', map { $_ => undef }
        qw(battery_charge_percent runtime_minutes load_percent model ups_name) };
    my $override = $ENV{IPFIRE_API_APCACCESS_FILE};
    my ($command) = grep { -x $_ } (defined($override) ? ($override)
        : qw(/usr/sbin/apcaccess /sbin/apcaccess /usr/bin/apcaccess));
    return $unavailable unless defined($command) && -x '/usr/bin/timeout';
    return $unavailable unless open my $reader, '-|', '/usr/bin/timeout', '-k', '0.5', '1',
        $command, 'status';
    my $size = read($reader, my $output, 8193);
    return $unavailable unless close($reader) && $size && $size <= 8192;
    my %values;
    for my $line (split /\n/, $output) {
        my ($key, $value) = $line =~ /\A([A-Z]+)[ \t]*:[ \t]*(\S.*?)\s*\z/;
        $values{$key} = $value if defined $key;
    }
    return $unavailable unless defined $values{STATUS};
    my %result = (%$unavailable, status => $values{STATUS}, model => $values{MODEL}, ups_name => $values{UPSNAME});
    my %metrics = (BCHARGE => ['battery_charge_percent', 'Percent'],
        TIMELEFT => ['runtime_minutes', 'Minutes'], LOADPCT => ['load_percent', 'Percent']);
    for my $field (keys %metrics) {
        my ($key, $unit) = @{$metrics{$field}};
        my ($number) = ($values{$field} // '') =~ /\A([0-9]+(?:\.[0-9]+)?)\s+\Q$unit\E\z/i;
        $result{$key} = 0 + $number if defined $number;
    }
    return \%result;
}

sub poll_addons {
    my ($now) = @_;
    if ($job) {
        return $job->{next_poll} if $now < $job->{next_poll};
        my $done = waitpid($job->{pid}, WNOHANG);
        return $job->{next_poll} = $now + 0.25
            if $done == 0 || ($done == -1 && $! == EINTR);
        if ($done > 0 && $? == 0 && seek($job->{output}, 0, 0)) {
            my $size = read($job->{output}, my $json, 1_048_577);
            $addons = eval { decode_json($json) } if $size && $size <= 1_048_576;
        }
        $job = undef;
    }
    return $next_sample if $now < $next_sample;
    $next_sample = $now + 60;

    my $output = eval { File::Temp->new(UNLINK => 1) };
    my $pid = $output ? fork() : undef;
    return $next_sample unless defined $pid;
    if ($pid == 0) {
        $SIG{TERM} = $SIG{INT} = 'DEFAULT';
        open STDERR, '>', '/dev/null' or POSIX::_exit(1);
        # The worker can outlive a listener reload. Release inherited sockets.
        if (opendir(my $fds, '/proc/self/fd')) {
            my @inherited = grep { /\A[0-9]+\z/ && $_ > 2
                && $_ != fileno($output) && $_ != fileno($fds) } readdir($fds);
            closedir $fds;
            POSIX::close($_) for @inherited;
        }
        local $ENV{LC_ALL} = 'C';
        print {$output} encode_json(_addon_sample());
        POSIX::_exit(close($output) ? 0 : 1);
    }
    $job = { pid => $pid, output => $output, next_poll => $now + 0.25 };
    return $job->{next_poll};
}

sub stop_addons {
    return unless $job;
    my $pid = $job->{pid};
    kill 'TERM', $pid if waitpid($pid, WNOHANG) == 0;
    $job = undef;
}

1;
