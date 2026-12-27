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

package IPFire::API::AdminProtocol;

use strict;
use warnings;

use Exporter 'import';
use JSON::PP;

our @EXPORT_OK = qw(read_message write_message);
my $json = JSON::PP->new->utf8->max_depth(8);
use constant MAX_MESSAGE => 65536;

sub read_message {
    my ($socket) = @_;
    my $size = unpack('N', _read_bytes($socket, 4));
    die "Invalid admin message length\n" if !$size || $size > MAX_MESSAGE;
    my $message = $json->decode(_read_bytes($socket, $size));
    die "Invalid admin message\n" unless ref($message) eq 'HASH';
    return $message;
}

sub write_message {
    my ($socket, $message) = @_;
    my $payload = $json->encode($message);
    die "Admin message is too large\n" if length($payload) > MAX_MESSAGE;
    print {$socket} pack('N', length($payload)), $payload or die "Cannot send admin message\n";
    $socket->flush() or die "Cannot send admin message\n";
}

sub _read_bytes {
    my ($socket, $size) = @_;
    my $buffer = '';
    while (length($buffer) < $size) {
        my $read = sysread($socket, my $part, $size - length($buffer));
        die "Incomplete admin message\n" unless $read;
        $buffer .= $part;
    }
    return $buffer;
}

1;
