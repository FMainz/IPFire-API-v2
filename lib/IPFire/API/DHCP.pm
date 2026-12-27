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

package IPFire::API::DHCP;

use strict;
use warnings;

use Exporter 'import';
use JSON::PP ();
use POSIX qw(strftime);
use Socket qw(AF_INET inet_pton);
use Time::Local qw(timegm_modern);

our @EXPORT_OK = qw(dhcp_leases);

my $cached_key;
my $cached_leases;

sub dhcp_leases {
    my $path = $ENV{IPFIRE_API_DHCP_LEASES_FILE} // '/var/state/dhcp/dhcpd.leases';
    return { leases => undef } unless open my $file, '<', $path;
    my @info = stat($file);
    return { leases => undef } unless @info;
    my $key = join "\0", $path, @info[0, 1, 7, 9, 10];
    if (!defined($cached_key) || $key ne $cached_key) {
        $cached_leases = _read_leases($file);
        $cached_key = $key;
    }

    my $now = time();
    my @leases;
    for my $record (@$cached_leases) {
        my ($lease, $expiry) = @$record;
        my $expired = defined($expiry) ? $expiry <= $now : $lease->{expires_never} ? 0 : undef;
        push @leases, {
            %$lease,
            status => !defined($expired) ? 'unknown' : $expired ? 'expired' : 'active',
            expired => !defined($expired) ? undef : $expired ? JSON::PP::true : JSON::PP::false,
        };
    }
    return { leases => \@leases };
}

sub _read_leases {
    my ($file) = @_;
    my %leases;
    my ($lease, $expiry, $depth, $fallback_hostname);
    while (my $line = <$file>) {
        $line =~ s/\r?\n\z//;
        if ($line =~ /\A\s*lease\s+([0-9.]+)\s*\{\s*(?:#.*)?$/) {
            my $address = $1;
            $lease = undef;
            next unless defined inet_pton(AF_INET, $address);
            $lease = {
                ip_address => $address,
                mac_address => undef,
                uid_hex => undef,
                hostname => undef,
                expires_at => undef,
                expires_never => JSON::PP::false,
                starts_at => undef,
                last_client_transaction_at => undef,
                binding_state => undef,
                next_binding_state => undef,
                rewind_binding_state => undef,
                lease_lines => [$line],
            };
            $expiry = undef;
            $fallback_hostname = undef;
            $depth = 1;
            next;
        }
        next unless $lease;
        push @{$lease->{lease_lines}}, $line;

        if ($depth == 1) {
            if ($line =~ /\A\s*(ends|starts|cltt)\s+([^;]+);/) {
                my ($key, $value) = ($1, $2);
                my $epoch = _lease_time($value);
                my $timestamp = defined($epoch) ? strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($epoch)) : undef;
                if ($key eq 'ends') {
                    $expiry = $epoch;
                    $lease->{expires_at} = $timestamp;
                    $lease->{expires_never} = $value =~ /\Anever\s*\z/ ? JSON::PP::true : JSON::PP::false;
                } elsif ($key eq 'starts') {
                    $lease->{starts_at} = $timestamp;
                } else {
                    $lease->{last_client_transaction_at} = $timestamp;
                }
            } elsif ($line =~ /\A\s*(?:(next|rewind)\s+)?binding\s+state\s+([\w-]+)\s*;/) {
                my $key = defined($1) ? $1 . '_binding_state' : 'binding_state';
                $lease->{$key} = $2;
            } elsif ($line =~ /\A\s*hardware\s+ethernet\s+((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s*;/i) {
                $lease->{mac_address} = lc $1;
            } elsif ($line =~ /\A\s*uid\s+"((?:\\[0-3][0-7]{2}|\\["\\]|[^"\\])*)"\s*;/) {
                my $uid = $1;
                $uid =~ s/\\(?:([0-3][0-7]{2})|(["\\]))/defined($1) ? chr(oct($1)) : $2/ge;
                $lease->{uid_hex} = join ':', map { sprintf '%02x', $_ } unpack('C*', $uid);
            } elsif ($line =~ /\A\s*uid\s+([0-9a-f]{1,2}(?::[0-9a-f]{1,2})*)\s*;/i) {
                $lease->{uid_hex} = join ':', map { sprintf '%02x', hex($_) } split /:/, $1;
            } elsif ($line =~ /\A\s*client-hostname\s+"((?:\\.|[^"\\])*)"\s*;/) {
                $lease->{hostname} = $1 =~ s/\\(["\\])/$1/gr;
            } elsif ($line =~ /\A\s*set\s+ClientHostName\s*=\s*"HOSTNAME=((?:\\.|[^"\\])+)"\s*;/) {
                $fallback_hostname = $1 =~ s/\\(["\\])/$1/gr;
            }
        }

        # Lease hooks can have nested blocks and quoted braces.
        $line =~ s/"(?:\\.|[^"\\])*"|#.*//g;
        $depth += ($line =~ tr/{/{/) - ($line =~ tr/}/}/);
        if ($depth == 0) {
            $lease->{hostname} //= $fallback_hostname;
            $leases{$lease->{ip_address}} = [$lease, $expiry];
            $lease = undef;
        }
    }
    return [map { $leases{$_} } sort keys %leases];
}

sub _lease_time {
    my ($value) = @_;
    return 0 + $1 if $value =~ /\Aepoch\s+([0-9]{1,12})\s*\z/;
    return undef unless $value =~ /\A[0-6]\s+([0-9]{4})\/([0-9]{1,2})\/([0-9]{1,2})\s+([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})\s*\z/;
    my ($year, $month, $day, $hour, $minute, $second) = ($1, $2, $3, $4, $5, $6);
    return eval { timegm_modern($second, $minute, $hour, $day, $month - 1, $year) };
}

1;
