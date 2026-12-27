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

package IPFire::API::Pakfire;

use strict;
use warnings;

use Errno qw(ENOENT);
use Exporter 'import';
use Fcntl qw(S_ISREG);
use JSON::PP ();
use POSIX qw(uname);
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);

our @EXPORT_OK = qw(installed_packages updates_status);

my $snapshot;
my $next_scan = 0;

sub _database {
    return $ENV{IPFIRE_API_PAKFIRE_DB_DIR} // '/opt/pakfire/db';
}

sub installed_packages {
    my $directory = $ENV{IPFIRE_API_PAKFIRE_INSTALLED_DIR} // _database() . '/installed';
    return undef unless opendir(my $dir, $directory);
    my %packages;
    while (defined(my $entry = readdir $dir)) {
        next unless $entry =~ /\Ameta-([A-Za-z0-9][A-Za-z0-9_.+-]*)\z/;
        my $package = $1;
        next if $package =~ /\Acore-upgrade(?:-|\z)/;
        next unless -f "$directory/$entry";
        if (!open(my $file, '<', "$directory/$entry")) {
            $packages{$package} = undef;
        } else {
            my %metadata;
            while (my $line = <$file>) {
                my ($key, $value) = $line =~ /\A(Name|ProgVersion|Release|Services):[ \t]*(.*?)\s*\z/;
                $metadata{$key} = $value if defined $key;
            }
            $packages{$package} = \%metadata;
        }
    }
    return \%packages;
}

sub _first_line {
    my ($path) = @_;
    return undef unless open my $file, '<', $path;
    my $line = <$file>;
    $line =~ s/\s+\z// if defined $line;
    return $line;
}

sub _number {
    my ($value) = @_;
    return defined($value) && $value =~ /\A[0-9]+\z/ ? 0 + $value : undef;
}

sub _core_versions {
    my ($db) = @_;
    my $installed = _number(_first_line("$db/core/mine"));
    my $available;
    if (open my $file, '<', "$db/lists/core-list.db") {
        while (my $line = <$file>) {
            if ($line =~ /\A\s*\$?core_release\s*=\s*['"]?([0-9]+)(?=['";\s]|\z)/) {
                $available = 0 + $1;
                last;
            }
        }
    }
    my $version_file = $ENV{IPFIRE_API_SYSTEM_RELEASE_FILE} // '/etc/system-release';
    my ($version) = (_first_line($version_file) // '') =~ /\bIPFire ([0-9]+(?:\.[0-9]+)+)\b/;
    my $core = {
        version => $version, installed_release => $installed, available_release => $available,
    };
    return ($core, undef) unless defined($installed) && defined($available);
    return ($core, $available > $installed ? { type => 'core', name => 'core', %$core } : {});
}

sub _package_updates {
    my ($db) = @_;
    return undef unless open my $file, '<', "$db/lists/packages_list.db";
    my %available;
    while (my $line = <$file>) {
        $line =~ s/\r?\n\z//;
        # Pakfire keeps the downloaded clear-signed catalog on disk.
        last if $line eq '-----BEGIN PGP SIGNATURE-----';
        next unless index($line, ';') >= 0 && $line !~ /\A\s*#/;
        my ($name, $version, $release) = split /;/, $line, 4;
        $release = _number($release);
        return undef unless $name =~ /\A[A-Za-z0-9][A-Za-z0-9_.+-]*\z/
            && defined($version) && length($version) && defined($release);
        $available{$name} //= [$version, $release];
    }

    my $installed = installed_packages();
    return undef unless defined $installed;
    my @updates;
    for my $package (sort keys %$installed) {
        my $metadata = $installed->{$package};
        return undef unless defined $metadata;
        my $name = $metadata->{Name} // $package;
        next unless exists $available{$name};
        my $release = _number($metadata->{Release});
        return undef unless defined $release;
        my ($version, $available_release) = @{$available{$name}};
        next unless $available_release > $release;
        push @updates, {
            type => 'package', name => $name, installed_version => $metadata->{ProgVersion},
            available_version => $version, installed_release => $release, available_release => $available_release,
        };
    }
    return \@updates;
}

sub _update_snapshot {
    my $db = _database();
    my ($core, $core_update) = _core_versions($db);
    my $packages = _package_updates($db);
    my $tree_file = $ENV{IPFIRE_API_PAKFIRE_SETTINGS_FILE} // '/var/ipfire/pakfire/settings';
    my $tree = '';
    if (open my $file, '<', $tree_file) {
        while (my $line = <$file>) {
            $tree = $1 if $line =~ /\A\s*TREE\s*=\s*['"]?(testing|unstable|stable)['"]?\s*\z/;
        }
    }
    my (undef, undef, undef, undef, $arch) = uname();
    my $suffix = $tree eq 'testing' ? '.1' : $tree eq 'unstable' ? '.2' : '';
    my $version = $core->{version};
    return {
        pakfire_version => defined($version) && defined($arch) ? "$version$suffix-$arch" : undef,
        core => $core,
        core_update => defined($core_update) ? (keys %$core_update ? JSON::PP::true : JSON::PP::false) : undef,
        package_updates => defined($packages) ? scalar @$packages : undef,
        available => defined($core_update) && defined($packages)
            ? [(keys %$core_update ? ($core_update) : ()), @$packages] : undef,
    };
}

sub updates_status {
    my $now = clock_gettime(CLOCK_MONOTONIC);
    if ($now >= $next_scan) {
        $snapshot = _update_snapshot();
        $next_scan = $now + 5;
    }

    my $lock = $ENV{IPFIRE_API_PAKFIRE_LOCK_FILE} // '/tmp/pakfire_lock';
    my @lock = lstat $lock;
    my $status = !@lock && $! == ENOENT ? 'idle' : 'unknown';
    # Pakfire creates a regular root-owned marker without a PID in /tmp.
    my $owner = exists($ENV{IPFIRE_API_PAKFIRE_LOCK_FILE}) ? $> : 0;
    $status = 'running' if @lock && S_ISREG($lock[2]) && $lock[4] == $owner;
    my $reboot = ($ENV{IPFIRE_API_PID_DIRECTORY} // '/var/run') . '/need_reboot';
    return {
        %$snapshot,
        operation => { status => $status, started_at => $status eq 'running' ? $lock[9] : undef },
        reboot_required => -e $reboot ? JSON::PP::true : $! == ENOENT ? JSON::PP::false : undef,
    };
}

1;
