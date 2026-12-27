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

sub services_status {
    my $proc = $ENV{IPFIRE_API_PROC_DIRECTORY} // '/proc';
    my $run = $ENV{IPFIRE_API_PID_DIRECTORY} // '/var/run';
    return { services => undef } unless opendir(my $dir, $proc);
    my %running;
    while (defined(my $pid = readdir $dir)) {
        next unless $pid =~ /\A[0-9]+\z/;
        my $name = _running_process($proc, $pid);
        $running{$name} = 1 if defined $name;
    }
    my %services = map { $_ => $running{$process_names{$_}} ? JSON::PP::true : JSON::PP::false }
        keys %process_names;
    for my $service (keys %pidfiles) {
        my ($path, $expected) = @{$pidfiles{$service}};
        if (open my $file, '<', "$run/$path") {
            my $running = grep {
                /\A\s*([1-9][0-9]*)\s*\z/ && (_running_process($proc, $1) // '') eq $expected
            } <$file>;
            $services{$service} = $running ? JSON::PP::true : JSON::PP::false;
        } else {
            $services{$service} = $! == ENOENT ? JSON::PP::false : undef;
        }
    }
    return { services => \%services };
}

sub addons_status { return { addons => $addons }; }

sub _addon_sample {
    my $installed = installed_packages();
    return undef unless defined $installed;
    my %installed_addons;
    for my $package (sort keys %$installed) {
        my $metadata = $installed->{$package};
        next unless defined $metadata;
        my %services;
        for my $service (split ' ', $metadata->{Services} // '') {
            next unless $service =~ /\A[A-Za-z0-9][A-Za-z0-9_.+-]*\z/;
            $services{$service} = _addon_service($package, $service) unless exists $services{$service};
        }
        my $running = grep { $_ } values %services;
        my $unknown = !keys(%services) || grep { !defined($_) } values %services;
        my $release = $metadata->{Release};
        $installed_addons{$package} = {
            version => $metadata->{ProgVersion},
            release => defined($release) && $release =~ /\A[0-9]+\z/ ? 0 + $release : undef,
            services => \%services,
            running => $running ? JSON::PP::true : $unknown ? undef : JSON::PP::false,
        };
    }
    if (exists $installed_addons{apcupsd}) {
        $installed_addons{apcupsd}{ups} = _apcupsd();
    }
    return \%installed_addons;
}

sub _addon_service {
    my ($package, $service) = @_;
    my $control = $ENV{IPFIRE_API_ADDONCTRL_FILE} // '/usr/local/bin/addonctrl';
    return undef unless -x $control && -x '/usr/bin/timeout';
    return undef unless open my $output, '-|', '/usr/bin/timeout', '-k', '1', '2',
        $control, $package, 'status', $service;
    my $size = read($output, my $status, 8193);
    close $output;
    return undef unless $size && $size <= 8192;
    return JSON::PP::false if $status =~ /\bis not running\b/i;
    return JSON::PP::true if $status =~ /\bis running\b/i;
    return undef;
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
