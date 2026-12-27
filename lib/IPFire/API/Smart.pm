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

use Errno qw(EINTR);
use Exporter 'import';
use File::Temp;
use JSON::PP qw(decode_json);
use POSIX qw(WNOHANG);

our @EXPORT_OK = qw(smart_snapshot poll_smart stop_smart);

use constant SAMPLE_INTERVAL => 3600;
use constant POLL_INTERVAL => 0.25;
use constant OUTPUT_LIMIT => 262144;
use constant DEVICE => '/dev/sda';

my $snapshot;
my $next_sample = 0;
my $job;

sub smart_snapshot { return $snapshot; }

sub poll_smart {
    my ($now) = @_;
    if ($job) {
        return $job->{next_poll} if $now < $job->{next_poll};
        my $done = waitpid($job->{pid}, WNOHANG);
        return $job->{next_poll} = $now + POLL_INTERVAL
            if $done == 0 || ($done == -1 && $! == EINTR);
        my $status = $?;
        my $exit = $status >> 8;
        # SMART health and log findings also use nonzero exit codes.
        if ($done > 0 && !($status & 127) && !($exit & 3) && $exit != 124) {
            my $sample = _decode_sample($job->{output});
            $snapshot = $sample if $sample;
        }
        $job = undef;
    }

    return $next_sample if $now < $next_sample;
    $next_sample = $now + SAMPLE_INTERVAL;
    my $smartctl = $ENV{IPFIRE_API_SMARTCTL_FILE} // '/usr/sbin/smartctl';
    return $next_sample unless -x $smartctl && -x '/usr/bin/timeout';

    my $output = eval { File::Temp->new(UNLINK => 1) };
    my $pid = $output ? fork() : undef;
    if (!defined($pid)) {
        warn "Cannot start the SMART sampler\n";
        return $next_sample;
    }
    if ($pid == 0) {
        $SIG{INT} = $SIG{TERM} = 'DEFAULT';
        open STDOUT, '>&', $output or POSIX::_exit(1);
        open STDERR, '>', '/dev/null' or POSIX::_exit(1);
        exec '/usr/bin/timeout', '-k', '1', '8', $smartctl, '-j', '-n', 'standby',
            '-H', '-A', '-l', 'error', DEVICE or POSIX::_exit(1);
    }
    $job = { pid => $pid, output => $output, next_poll => $now + POLL_INTERVAL };
    return $job->{next_poll};
}

sub stop_smart {
    return unless $job;
    my $pid = $job->{pid};
    kill 'TERM', $pid if waitpid($pid, WNOHANG) == 0;
    $job = undef;
}

sub _decode_sample {
    my ($output) = @_;
    return undef unless seek($output, 0, 0);
    my $length = read($output, my $json, OUTPUT_LIMIT + 1);
    return undef unless defined($length) && $length > 0 && $length <= OUTPUT_LIMIT;
    my $data = eval { decode_json($json) };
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
    return { %sample, device => DEVICE, sampled_at => time() };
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
