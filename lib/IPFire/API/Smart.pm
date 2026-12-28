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

package IPFire::API::Smart;

use strict;
use warnings;

use Cwd qw(abs_path);
use Errno qw(EINTR);
use Exporter 'import';
use File::Temp;
use JSON::PP qw(decode_json);
use POSIX qw(WNOHANG);

our @EXPORT_OK = qw(smart_snapshot smart_devices_snapshot poll_smart stop_smart);

use constant SAMPLE_INTERVAL => 3600;
use constant POLL_INTERVAL => 0.25;
use constant OUTPUT_LIMIT => 262144;
# Retain the former sda snapshot as a compatibility alias. New clients use
# the per-device inventory and separate observation timestamps.
my $inventory;
my %samples;
my %states;
my @pending;
my $next_sample = 0;
my $job;

sub smart_snapshot { return $samples{sda}; }

sub smart_devices_snapshot {
    return undef unless defined $inventory;
    my %result;
    for my $name (keys %$inventory) {
        $result{$name} = {
            device => "/dev/$name",
            %{ $samples{$name} // { map { $_ => undef }
                qw(health temperature power_on_hours power_cycles errors sampled_at) } },
            power_state => $states{$name}{power_state} // 'unknown',
            power_state_sampled_at => $states{$name}{power_state_sampled_at},
        };
    }
    return \%result;
}

sub _discover_devices {
    my $directory = $ENV{IPFIRE_API_BLOCK_DIRECTORY} // '/sys/block';
    return undef unless opendir(my $dir, $directory);
    my %devices;
    for my $name (sort readdir $dir) {
        # Only whole devices with a backing device, not partitions,
        # loop/RAM devices, optical drives or software RAID arrays.
        next unless $name =~ /\A[a-zA-Z0-9][a-zA-Z0-9._-]*\z/
            && $name !~ /\Asr[0-9]+\z/ && -d "$directory/$name/device";
        my $path = abs_path("$directory/$name/device");
        next unless defined $path;
        # Avoid smartctl auto-detection: it can wake disks before -n is
        # evaluated. Probe only direct ATA/SATA devices with an explicit
        # type and an exit status for an unsupported power-mode check.
        my $type;
        $type = 'sat' if $name =~ /\Asd[a-z]+\z/ && $path =~ m{/ata[0-9]+/};
        $type = 'ata' if $name =~ /\Ahd[a-z]+\z/ && $path =~ m{/ide[0-9]+/};
        $devices{$name} = { path => $path, type => $type };
    }
    return \%devices;
}

sub _record_state {
    my ($name, $state) = @_;
    $states{$name} = { power_state => $state, power_state_sampled_at => time() };
}

sub _read_json {
    my ($output) = @_;
    return undef unless seek($output, 0, 0);
    my $length = read($output, my $json, OUTPUT_LIMIT + 1);
    return undef unless defined($length) && $length > 0 && $length <= OUTPUT_LIMIT;
    my $data = eval { decode_json($json) };
    return ref($data) eq 'HASH' ? $data : undef;
}

sub _power_state {
    my ($data, $exit, $sample) = @_;
    return 'unknown' unless ref($data) eq 'HASH';
    # -n standby,3,5 gives distinct early-exit statuses for standby/sleep
    # and unsupported checks. Confirm the former with smartctl's message.
    if ($exit == 3) {
        my $messages = _field($data, qw(smartctl messages));
        if (ref($messages) eq 'ARRAY') {
            for my $message (@$messages) {
                next unless ref($message) eq 'HASH' && defined($message->{string});
                return 'standby' if $message->{string} =~ /\bDevice is in (?:STANDBY|SLEEP)\b/i;
            }
        }
        return 'unknown';
    }
    return 'unknown' if $exit == 5 || $exit == 124 || ($exit & 3);
    return 'active' if $sample;
    return 'unknown';
}

sub poll_smart {
    my ($now) = @_;
    if ($job) {
        return $job->{next_poll} if $now < $job->{next_poll};
        my $done = waitpid($job->{pid}, WNOHANG);
        return $job->{next_poll} = $now + POLL_INTERVAL
            if $done == 0 || ($done == -1 && $! == EINTR);
        my $status = $?;
        my $exit = $status >> 8;
        my $name = $job->{name};
        my $data = $done > 0 && !($status & 127) ? _read_json($job->{output}) : undef;
        my $sample = _decode_sample($data, "/dev/$name");
        my $state = _power_state($data, $exit, $sample);
        _record_state($name, $state);
        # Never replace the most recent good SMART measurement merely
        # because the drive is asleep or a probe failed.
        if ($state eq 'active') {
            $samples{$name} = $sample if $sample;
        }
        $job = undef;
    }

    if (!@pending) {
        return $next_sample if $now < $next_sample;
        $next_sample = $now + SAMPLE_INTERVAL;
        my $discovered = _discover_devices();
        return $next_sample unless defined $discovered;
        my $previous = $inventory // {};
        for my $name (keys %$previous) {
            if (!exists $discovered->{$name}
                    || $previous->{$name}{path} ne $discovered->{$name}{path}) {
                delete $samples{$name};
                delete $states{$name};
            }
        }
        $inventory = $discovered;
        for my $name (sort keys %$inventory) {
            if (defined $inventory->{$name}{type}) {
                push @pending, $name;
            } else {
                _record_state($name, 'unknown');
            }
        }
    }

    my $smartctl = $ENV{IPFIRE_API_SMARTCTL_FILE} // '/usr/sbin/smartctl';
    if (!(-x $smartctl && -x '/usr/bin/timeout')) {
        _record_state($_, 'unknown') for @pending;
        @pending = ();
        return $next_sample;
    }
    while (@pending) {
        my $name = shift @pending;
        my $type = $inventory->{$name}{type};
        my $output = eval { File::Temp->new(UNLINK => 1) };
        my $pid = $output ? fork() : undef;
        if (!defined($pid)) {
            _record_state($name, 'unknown');
            warn "Cannot start the SMART sampler\n";
            next;
        }
        if ($pid == 0) {
            $SIG{INT} = $SIG{TERM} = 'DEFAULT';
            open STDOUT, '>&', $output or POSIX::_exit(1);
            open STDERR, '>', '/dev/null' or POSIX::_exit(1);
            if (opendir(my $fds, '/proc/self/fd')) {
                my @inherited = grep { /\A[0-9]+\z/ && $_ > 2
                    && $_ != fileno($output) && $_ != fileno($fds) } readdir($fds);
                closedir $fds;
                POSIX::close($_) for @inherited;
            }
            local $ENV{LC_ALL} = 'C';
            exec '/usr/bin/timeout', '-k', '1', '8', $smartctl, '-j', '-d', $type,
                '-n', 'standby,3,5', '-H', '-A', '-l', 'error', "/dev/$name" or POSIX::_exit(1);
        }
        $job = { pid => $pid, name => $name, output => $output, next_poll => $now + POLL_INTERVAL };
        return $job->{next_poll};
    }
    return $next_sample;
}

sub stop_smart {
    @pending = ();
    return unless $job;
    my $pid = $job->{pid};
    kill 'TERM', $pid if waitpid($pid, WNOHANG) == 0;
    $job = undef;
}

sub _decode_sample {
    my ($data, $device) = @_;
    my $health = _field($data, qw(smart_status passed));
    $health = undef unless JSON::PP::is_bool($health);
    my %sample = (
        health => $health,
        temperature => _number($data, qw(temperature current)),
        power_on_hours => _number($data, qw(power_on_time hours)),
        power_cycles => _number($data, 'power_cycle_count'),
        errors => _number($data, qw(ata_smart_error_log summary count)),
    );
    return undef unless grep { defined $_ } values %sample;
    return { %sample, device => $device, sampled_at => time() };
}

sub _number {
    my ($data, @keys) = @_;
    my $value = _field($data, @keys);
    return defined($value) && !ref($value) && $value =~ /\A-?[0-9]+\z/ ? 0 + $value : undef;
}

sub _field {
    my ($data, @keys) = @_;
    for my $key (@keys) {
        return undef unless ref($data) eq 'HASH';
        $data = $data->{$key};
    }
    return $data;
}

1;
