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

package IPFire::API::Config;

use strict;
use warnings;

use Exporter 'import';

our @EXPORT_OK = qw(get_config);

sub get_config {
    return {
        host             => $ENV{IPFIRE_API_HOST},
        port             => $ENV{IPFIRE_API_PORT}       // 8444,
        cert_file        => $ENV{IPFIRE_API_CERT_FILE}  // '/etc/httpd/server.crt',
        key_file         => $ENV{IPFIRE_API_KEY_FILE}   // '/etc/httpd/server.key',
        client_dir       => $ENV{IPFIRE_API_CLIENT_DIR} // '/var/ipfire/api-v2-clients',
        allowed_networks => $ENV{IPFIRE_API_ALLOWED_NETWORKS},
        network_settings_file => $ENV{IPFIRE_API_NETWORK_SETTINGS_FILE} // '/var/ipfire/api-v2-network.json',
        ethernet_settings_file => $ENV{IPFIRE_API_ETHERNET_SETTINGS_FILE} // '/var/ipfire/ethernet/settings',
        admin_socket => $ENV{IPFIRE_API_ADMIN_SOCKET} // '/run/ipfire-api-v2-admin/control.sock',
        log_file  => $ENV{IPFIRE_API_LOG_FILE},
        log_level => $ENV{IPFIRE_API_LOG_LEVEL} // "INFO",
    };
}

1;
