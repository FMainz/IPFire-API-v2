#!/usr/bin/env perl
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

use strict;
use warnings;

use FindBin;
use lib "$FindBin::Bin/../lib";

use IPFire::API::Auth;
use IPFire::API::Config qw(get_config);

my ($command, $name, @selection) = @ARGV;
my $clients = IPFire::API::Auth->new(get_config()->{client_dir});
if ((@ARGV == 2 || @ARGV == 3) && $command eq 'add') {
    print $clients->add_client($name, $selection[0]), "\n";
} elsif (@ARGV == 1 && $command eq 'list') {
    print $_->{name}, "\t", join(',', @{$_->{permissions}}), "\n" for $clients->client_records();
} elsif (@ARGV == 3 && $command eq 'set-role') {
    $clients->set_permissions($name, $selection[0]);
} elsif (@ARGV >= 2 && $command eq 'set-permissions') {
    $clients->set_permissions($name, \@selection);
} elsif (@ARGV == 2 && $command eq 'rotate') {
    print $clients->rotate_token($name), "\n";
} elsif (@ARGV == 2 && $command eq 'revoke') {
    $clients->revoke_client($name);
} else {
    die "Usage: perl bin/ipfire-api-clients.pl add <name> [monitoring|status] | list | "
        . "set-permissions <name> [status.read] [monitoring.read] | "
        . "set-role <name> <monitoring|status> | rotate <name> | revoke <name>\n";
}
