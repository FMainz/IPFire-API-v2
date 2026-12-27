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

package IPFire::API::Auth;

use strict;
use warnings;
use feature 'bitwise';

use Digest::SHA qw(sha256_hex);
use Errno qw(EEXIST);
use Fcntl qw(LOCK_EX O_DIRECTORY O_NOFOLLOW O_NONBLOCK O_RDONLY S_ISDIR S_ISREG);
use File::Temp;

my $client_name = qr/[a-z0-9][a-z0-9_-]{0,63}/;
my @permissions = qw(status.read monitoring.read);
my %preset = (
    monitoring => [qw(status.read monitoring.read)],
    status => ['status.read'],
);

sub permissions { return @permissions; }
sub default_permissions { return @{$preset{monitoring}}; }

sub new {
    my ($class, $directory) = @_;
    return bless { directory => $directory }, $class;
}

sub add_client {
    my ($self, $name, $selection) = @_;
    my $path = $self->_client_path($name) or die "Invalid client name\n";
    my $permissions = _validated_permissions($selection // 'monitoring');
    mkdir $self->{directory}, 0700 or $! == EEXIST
        or die "Cannot create client directory: $!\n";
    my $lock = $self->_lock_directory();
    my $token = _generate_token($name);
    $self->_save_client($path, $permissions, sha256_hex($token), 0);
    return $token;
}

sub set_permissions {
    my ($self, $name, $selection) = @_;
    my $path = $self->_client_path($name) or die "Invalid client name\n";
    my $permissions = _validated_permissions($selection);
    my $lock = $self->_lock_directory();
    my (undef, $digest) = $self->_client_record($name);
    die "Client not found\n" unless defined $digest;
    $self->_save_client($path, $permissions, $digest, 1);
}

sub rotate_token {
    my ($self, $name) = @_;
    my $path = $self->_client_path($name) or die "Invalid client name\n";
    my $lock = $self->_lock_directory();
    my ($permissions) = $self->_client_record($name);
    die "Client not found\n" unless defined $permissions;
    my $token = _generate_token($name);
    $self->_save_client($path, $permissions, sha256_hex($token), 1);
    return $token;
}

sub _generate_token {
    my ($name) = @_;
    open my $random, '<:raw', '/dev/urandom' or die "Cannot open random source: $!\n";
    read($random, my $secret, 32) == 32 or die "Cannot generate client token\n";
    return $name . '.' . unpack('H*', $secret);
}

sub _save_client {
    my ($self, $path, $permissions, $digest, $replace) = @_;
    my $selection = join ',', @$permissions;
    my $file = File::Temp->new(DIR => $self->{directory});
    print {$file} "permissions=$selection $digest\n" or die "Cannot write client record: $!\n";
    close $file or die "Cannot close client record: $!\n";
    if ($replace) {
        rename($file->filename(), $path) or die "Cannot update client: $!\n";
    } else {
        link($file->filename(), $path) or die "Cannot add client: $!\n";
    }
}

sub list_clients {
    my ($self) = @_;
    return map { $_->{name} } $self->client_records();
}

sub client_records {
    my ($self) = @_;
    return unless -e $self->{directory};
    $self->_private_directory() or die "Client directory must be private and owned by this user\n";
    opendir my $dir, $self->{directory} or die "Cannot open client directory: $!\n";
    my @records;
    for my $name (readdir $dir) {
        next unless $name =~ s/\.client\z//;
        my ($permissions) = $self->_client_record($name);
        push @records, { name => $name, permissions => $permissions } if defined $permissions;
    }
    return sort { $a->{name} cmp $b->{name} } @records;
}

sub revoke_client {
    my ($self, $name) = @_;
    my $path = $self->_client_path($name) or die "Invalid client name\n";
    my $lock = $self->_lock_directory();
    unlink($path) or die "Cannot revoke client: $!\n";
}

sub authenticate {
    my ($self, $header) = @_;
    return unless defined $header && $header =~ /\A(?i:Bearer) ($client_name\.[0-9a-f]{64})\z/;
    my $token = $1;
    my ($name) = split /\./, $token, 2;
    my $identity = { name => $name, digest => sha256_hex($token) };
    return $identity if $self->permissions_for($identity);
    return;
}

sub permissions_for {
    my ($self, $identity) = @_;
    return unless $identity;

    my ($permissions, $digest) = $self->_client_record($identity->{name});
    return unless defined $digest && unpack('%32C*', $digest ^. $identity->{digest}) == 0;
    return { map { $_ => 1 } @$permissions };
}

sub _normalized_permissions {
    my ($selection) = @_;
    return $preset{$selection} if defined $selection && !ref($selection);
    return unless ref($selection) eq 'ARRAY';
    my %allowed = map { $_ => 1 } @permissions;
    my %selected;
    for my $permission (@$selection) {
        return unless defined $permission && !ref($permission) && $allowed{$permission};
        return if $selected{$permission}++;
    }
    return [grep { $selected{$_} } @permissions];
}

sub _validated_permissions {
    return _normalized_permissions($_[0]) // die "Invalid client permissions\n";
}

sub _client_path {
    my ($self, $name) = @_;
    return unless defined $name && $name =~ /\A$client_name\z/;
    return "$self->{directory}/$name.client";
}

sub _private_directory {
    my ($self) = @_;
    my @info = lstat $self->{directory};
    return @info && S_ISDIR($info[2]) && $info[4] == $> && !($info[2] & 0077);
}

sub _lock_directory {
    my ($self) = @_;
    sysopen my $directory, $self->{directory}, O_RDONLY | O_DIRECTORY | O_NOFOLLOW
        or die "Cannot open client directory: $!\n";
    my @info = stat $directory;
    die "Client directory must be private and owned by this user\n"
        unless @info && $info[4] == $> && !($info[2] & 0077);
    flock($directory, LOCK_EX) or die "Cannot lock client directory: $!\n";
    return $directory;
}

sub _client_record {
    my ($self, $name) = @_;
    my $path = $self->_client_path($name);
    return unless defined $path && $self->_private_directory();
    sysopen my $file, $path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW or return;
    my @info = stat $file;
    return unless @info && S_ISREG($info[2]) && $info[4] == $> && !($info[2] & 0077);

    my $size = read($file, my $record, 1025);
    return unless $size && $size <= 1024 && $record =~ /\A(\S+) ([0-9a-f]{64})\n\z/;
    my ($selection, $digest) = ($1, $2);
    if ($selection =~ s/\Apermissions=//) {
        $selection = [split /,/, $selection, -1];
    }
    my $permissions = _normalized_permissions($selection) or return;
    return ($permissions, $digest);
}

1;
