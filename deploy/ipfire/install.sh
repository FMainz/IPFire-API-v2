#!/bin/bash
set -euo pipefail
umask 022

source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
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

mkdir -p -- \
    "$dest/usr/local/lib/API" "$dest/usr/local/lib/IPFire" "$dest/usr/local/sbin" \
    "$dest/srv/web/ipfire/cgi-bin" "$dest/var/ipfire/menu.d" "$dest/etc/rc.d/init.d"
if [[ ! -L $namespace ]]; then
    ln -s ../API "$namespace"
fi

install "${owner[@]}" -m 0644 "$source_dir"/lib/IPFire/API/*.pm "$dest/usr/local/lib/API/"
install "${owner[@]}" -m 0755 \
    "$source_dir/bin/ipfire-api-daemon.pl" "$source_dir/bin/ipfire-api-admin.pl" \
    "$source_dir/bin/ipfire-api-clients.pl" "$dest/usr/local/sbin/"
install "${owner[@]}" -m 0755 \
    "$source_dir/cgi-bin/api.cgi" "$source_dir/cgi-bin/api-admin.cgi" "$dest/srv/web/ipfire/cgi-bin/"
install "${owner[@]}" -m 0644 "$source_dir/deploy/ipfire/EX-ipfire-api-v2.menu" "$dest/var/ipfire/menu.d/"
install "${owner[@]}" -m 0755 "$source_dir/deploy/ipfire/ipfire-api-v2" "$dest/etc/rc.d/init.d/"
