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

if [[ $# != 1 || $1 != *.tar.gz ]]; then
    printf 'Usage: %s OUTPUT.tar.gz\n' "$0" >&2
    exit 2
fi

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source_dir=$(cd -- "$script_dir/../.." && pwd)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT

package=$stage/ipfire-api
DESTDIR=$package/files IPFIRE_V2_PACKAGE_BUILD=1 bash "$script_dir/install.sh"
install -m 0755 "$script_dir/install.sh" "$package/install.sh"
install -m 0644 "$source_dir/README.md" "$source_dir/README_de.md" "$source_dir/LICENSE" "$package/"
mkdir -p "$package/docs/images"
install -m 0644 "$source_dir/docs/images/ipfire-api-logo-v2.svg" "$package/docs/images/"
tar -czf "$1" -C "$stage" ipfire-api
printf 'Created %s\n' "$1"
