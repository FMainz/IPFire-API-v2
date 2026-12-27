#!/bin/bash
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

set -euo pipefail
umask 022

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ -d $script_dir/files ]]; then
    modules=$script_dir/files/usr/local/lib/API
    programs=$script_dir/files/usr/local/sbin
    cgi=$script_dir/files/srv/web/ipfire/cgi-bin
    menu=$script_dir/files/var/ipfire/menu.d
    init=$script_dir/files/etc/rc.d/init.d
    logrotate_config=$script_dir/files/etc/logrotate.d/ipfire-api-v2
else
    source_dir=$(cd -- "$script_dir/../.." && pwd)
    modules=$source_dir/lib/IPFire/API
    programs=$source_dir/bin
    cgi=$source_dir/cgi-bin
    menu=$script_dir
    init=$script_dir
    logrotate_config=$script_dir/ipfire-api-v2.logrotate
fi
dest=${DESTDIR:-}
owner=()
if [[ -z $dest ]]; then
    if (( EUID != 0 )); then
        printf 'Run this installer as root on IPFire.\n' >&2
        exit 1
    fi
    owner=(-o root -g root)
fi

# Map IPFire::API to the single installed module directory.
namespace=$dest/usr/local/lib/IPFire/API
if [[ -e $namespace || -L $namespace ]]; then
    if [[ ! -L $namespace || $(readlink -- "$namespace") != ../API ]]; then
        printf 'Unexpected Perl module path: %s\n' "$namespace" >&2
        exit 1
    fi
fi

printf 'Installing IPFire API v2 in %s\n' "${dest:-/}"
mkdir -pv -- \
    "$dest/usr/local/lib/API" "$dest/usr/local/lib/IPFire" "$dest/usr/local/sbin" \
    "$dest/srv/web/ipfire/cgi-bin" "$dest/var/ipfire/menu.d" "$dest/etc/rc.d/init.d" \
    "$dest/etc/logrotate.d"
mkdir -pv -m 0750 -- "$dest/var/log/ipfire-api-v2"
if [[ ! -L $namespace ]]; then
    ln -sv ../API "$namespace"
fi

install -v "${owner[@]}" -m 0644 "$modules"/*.pm "$dest/usr/local/lib/API/"
install -v "${owner[@]}" -m 0755 \
    "$programs/ipfire-api-daemon.pl" "$programs/ipfire-api-admin.pl" \
    "$programs/ipfire-api-clients.pl" "$dest/usr/local/sbin/"
install -v "${owner[@]}" -m 0755 "$cgi/api-admin.cgi" "$dest/srv/web/ipfire/cgi-bin/"
legacy=$dest/srv/web/ipfire/cgi-bin/api.cgi
if [[ -e $legacy || -L $legacy ]]; then
    printf 'Keeping existing %s\n' "$legacy"
elif [[ -f $cgi/api.cgi && ! -d $script_dir/files && -z ${IPFIRE_V2_PACKAGE_BUILD:-} ]]; then
    install -v "${owner[@]}" -m 0755 "$cgi/api.cgi" "$legacy"
fi
install -v "${owner[@]}" -m 0644 "$menu/EX-ipfire-api-v2.menu" "$dest/var/ipfire/menu.d/"
install -v "${owner[@]}" -m 0755 "$init/ipfire-api-v2" "$dest/etc/rc.d/init.d/"
install -v "${owner[@]}" -m 0644 "$logrotate_config" "$dest/etc/logrotate.d/ipfire-api-v2"
printf 'IPFire API v2 files installed successfully.\n'
