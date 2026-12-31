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

use Digest::SHA qw(sha256_hex);
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use IO::Select;
use IO::Socket::INET;
use IO::Socket::SSL;
use JSON::PP;
use Time::HiRes qw(sleep clock_gettime CLOCK_MONOTONIC);
use IPFire::API::NetworkSettings qw(save_network_settings);

my $checks = 0;
my $failures = 0;
my $json = JSON::PP->new->utf8->canonical;

sub check {
    my ($passed, $description) = @_;

    ++$checks;
    ++$failures unless $passed;
    print($passed ? "ok $checks - $description\n" : "not ok $checks - $description\n");
}

sub skip_all {
    my ($reason) = @_;

    print "1..0 # SKIP $reason\n";
    exit 0;
}

my $probe = IO::Socket::INET->new(LocalAddr => '127.0.0.1', Listen => 1)
    or skip_all("loopback listener unavailable: $!");
$probe->close();

my $tmp = tempdir(CLEANUP => 1);
my $cert = "$tmp/server.crt";
my $key = "$tmp/server.key";
my $generated = system('openssl', 'req', '-x509', '-newkey', 'ec',
    '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-set_serial', '3', '-addext', 'subjectAltName=DNS:localhost',
    '-keyout', $key, '-out', $cert);
skip_all('OpenSSL command unavailable') if $generated == -1;
die "Could not create test certificate\n" if $generated;

local %ENV = (%ENV,
    IPFIRE_API_PORT => 0,
    IPFIRE_API_CERT_FILE => $cert,
    IPFIRE_API_KEY_FILE => $key,
    IPFIRE_API_CLIENT_DIR => "$tmp/clients",
    IPFIRE_API_NETWORK_SETTINGS_FILE => "$tmp/network.json",
    IPFIRE_API_ETHERNET_SETTINGS_FILE => "$tmp/ethernet.settings",
    IPFIRE_API_RED_DIRECTORY => "$tmp/red",
    IPFIRE_API_DDNS_FILE => "$tmp/ddns.config",
    IPFIRE_API_IPV4_ROUTE_FILE => "$tmp/ipv4-routes",
    IPFIRE_API_PPP_SETTINGS_FILE => "$tmp/ppp.settings",
    IPFIRE_API_PROC_DIRECTORY => "$tmp/proc",
    IPFIRE_API_PID_DIRECTORY => "$tmp/run",
    IPFIRE_API_DNS_DIRECTORY => "$tmp/dns",
    IPFIRE_API_HOSTS_FILE => "$tmp/hosts",
    IPFIRE_API_PAKFIRE_INSTALLED_DIR => "$tmp/installed",
    IPFIRE_API_PAKFIRE_DB_DIR => "$tmp/pakfire",
    IPFIRE_API_PAKFIRE_LOCK_FILE => "$tmp/pakfire_lock",
    IPFIRE_API_PAKFIRE_SETTINGS_FILE => "$tmp/pakfire.settings",
    IPFIRE_API_SYSTEM_RELEASE_FILE => "$tmp/system-release",
    IPFIRE_API_ADDONCTRL_FILE => "$tmp/addonctrl",
    IPFIRE_API_RED_RESOLVER_FILE => "$tmp/resolve-red",
    IPFIRE_API_NET_DIRECTORY => "$tmp/net",
    IPFIRE_API_VLANS_FILE => "$tmp/vlans",
    IPFIRE_API_IP_FILE => "$tmp/ip",
    IPFIRE_API_DF_FILE => "$tmp/df",
    IPFIRE_API_DISKSTATS_FILE => "$tmp/diskstats",
    IPFIRE_API_CONNTRACK_DIRECTORY => "$tmp/conntrack",
    IPFIRE_API_CONNTRACK_TABLE_FILE => "$tmp/getconntracktable",
    IPFIRE_API_VNSTAT_FILE => "$tmp/no-vnstat",
    IPFIRE_API_GATEWAY_RRD_FILE => "$tmp/gateway.rrd",
    IPFIRE_API_RRDTOOL_FILE => "$tmp/rrdtool",
    IPFIRE_API_TRACEPATH_TARGET_FILE => "$tmp/no-target",
    IPFIRE_API_APCACCESS_FILE => "$tmp/apcaccess",
    IPFIRE_API_OPENVPN_CERT_DIR => "$tmp/ovpn",
    IPFIRE_API_WEBGUI_PORT => 1,
    IPFIRE_API_BACKUP_DIRECTORY => "$tmp/backup",
    IPFIRE_API_BACKUP_ISO_DIRECTORY => "$tmp/iso",
    IPFIRE_API_FIREINFO_FILE => "$tmp/fireinfo.json",
    IPFIRE_API_ETHTOOL_FILE => "$tmp/ethtool",
    IPFIRE_API_SMARTCTL_FILE => "$tmp/smartctl",
    IPFIRE_API_BLOCK_DIRECTORY => "$tmp/block",
    IPFIRE_API_SENSORS_FILE => "$tmp/sensors",
    IPFIRE_API_LOADAVG_FILE => "$tmp/loadavg",
    IPFIRE_API_CPU_STAT_FILE => "$tmp/cpu-stat",
    IPFIRE_API_CPUINFO_FILE => "$tmp/cpuinfo",
    IPFIRE_API_CPU_SYS_DIRECTORY => "$tmp/cpu-sys",
    IPFIRE_API_MEMINFO_FILE => "$tmp/meminfo",
    IPFIRE_API_DHCP_LEASES_FILE => "$tmp/dhcpd.leases",
);
mkdir "$tmp/red" or die "Could not create temporary RED directory: $!";
my $statistics = "$tmp/net/ppp0/statistics";
for my $dir ("$tmp/net", "$tmp/net/ppp0", $statistics, "$tmp/net/red0", "$tmp/net/red0/statistics",
        "$tmp/net/green0", "$tmp/net/green0/statistics") {
    mkdir $dir or die "Could not create $dir: $!";
}
sub write_fixture {
    my ($path, $value) = @_;
    open my $file, '>', $path or die "Could not write $path: $!";
    print {$file} "$value\n";
    close $file or die "Could not close $path: $!";
}
for my $dir (qw(conntrack ovpn backup backup/addons backup/addons/backup backup/addons/includes iso)) {
    mkdir "$tmp/$dir" or die "Could not create $dir: $!";
}
write_fixture("$tmp/gateway.rrd", "latency stddev loss\n" . (time() - 3) . ": U U 100.000000");
write_fixture("$tmp/rrdtool", <<'RRD');
#!/bin/sh
[ "$1" = lastupdate ] || exit 1
cat "$2"
RRD
chmod 0700, "$tmp/rrdtool" or die $!;
write_fixture("$tmp/conntrack/nf_conntrack_count", "1234");
write_fixture("$tmp/conntrack/nf_conntrack_max", "262144");
write_fixture("$tmp/getconntracktable", <<'CT');
#!/bin/sh
echo 'ipv4 2 tcp 6 300 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=1234 dport=443 src=198.51.100.1 dst=192.0.2.1 sport=443 dport=1234 [ASSURED] use=1'
echo 'ipv6 10 udp 17 20 src=2001:db8::1 dst=2001:db8::2 sport=123 dport=456 [UNREPLIED] src=2001:db8::2 dst=2001:db8::1 sport=456 dport=123 use=1'
CT
chmod 0700, "$tmp/getconntracktable" or die $!;
symlink $cert, "$tmp/ovpn/servercert.pem" or die "Could not link server certificate: $!";
write_fixture("$tmp/ovpn/index.txt", join("\n",
    "V\t491231120000Z\t\t0003\tunknown\t/CN=server",
    "V\t491231120000Z\t\t04\tunknown\t/CN=client",
    "R\t20491231120000Z\t261129010000Z\t05\tunknown\t/CN=revoked",
    "V\t001231120000Z\t\t06\tunknown\t/CN=expired",
));
write_fixture("$tmp/backup/system.ipf", 'backup fixture');
write_fixture("$tmp/backup/addons/backup/example.ipf", 'addon fixture');
write_fixture("$tmp/backup/addons/includes/example", 'addon include fixture');
write_fixture("$tmp/iso/ipfire-2026-11-30-10:35.iso", 'ISO fixture');
symlink "$tmp/backup/system.ipf", "$tmp/backup/link.ipf" or die "Could not link backup: $!";
write_fixture("$tmp/vlans", "GREEN_VLAN_ID='25'\nGREEN_PARENT_DEV=02:00:00:00:00:01\nGREEN_MAC_ADDRESS=02:00:00:00:00:02\nBLUE_VLAN_ID=4095");
write_fixture("$tmp/ip", <<'IP');
#!/bin/sh
case "$*" in
    '-4 -j address show')
        echo '[{"ifname":"green0","addr_info":[{"family":"inet","local":"192.0.2.9","prefixlen":24},{"family":"inet","local":"198.51.100.1","prefixlen":24}]},{"ifname":"red0","addr_info":[]},{"ifname":"ppp0","addr_info":[{"family":"inet","local":"192.0.2.42","prefixlen":32}]}]' ;;
    '-4 -j neigh show')
        echo '[{"dst":"192.0.2.9","dev":"green0","lladdr":"12:34:56:78:9A:BC","state":["STALE"]}]' ;;
    '-4 -j route show table main')
        echo '[{"dst":"default","gateway":"192.0.2.1","dev":"red0","protocol":"static","metric":10,"flags":["linkdown","onlink"]}]' ;;
    '-4 -j route show table 220')
        echo 'Error: ipv4: FIB table does not exist.' >&2; exit 2 ;;
    *) exit 1 ;;
esac
IP
write_fixture("$tmp/df", <<'DF');
#!/bin/sh
[ "$*" = '-l -B1 --output=source,fstype,size,used,avail,pcent,itotal,iused,iavail,ipcent,target' ] || exit 1
printf '%s\n' 'Filesystem Type 1B-blocks Used Avail Use% Inodes IUsed IFree IUse% Mounted on' \
    '/dev/test1 ext4 100000 20000 75000 22% 10000 500 9500 5% /' \
    '/dev/nvme0n1p1 vfat 50000 100 49900 1% 0 0 0 - /boot'
DF
chmod 0700, "$tmp/df" or die "Could not enable df fixture: $!";
write_fixture("$tmp/diskstats", "8 0 sda 10 0 40 0 20 0 80 0 0 90 0\n259 0 nvme0n1 100 0 400 0 200 0 800 0 1 900 0");
write_fixture("$tmp/apcaccess", <<'APC');
#!/bin/sh
[ "$*" = 'status' ] || exit 1
printf '%s\n' 'UPSNAME  : lab' 'MODEL    : test UPS' 'STATUS   : ONLINE' \
    'BCHARGE  : 100.0 Percent' 'TIMELEFT : 14.5 Minutes' 'LOADPCT  : 23.0 Percent'
APC
chmod 0700, "$tmp/ip", "$tmp/apcaccess" or die "Could not enable diagnostics fixtures: $!";
mkdir "$tmp/proc" or die "Could not create temporary process directory: $!";
for my $dir (qw(proc/41 proc/42 proc/43 proc/44 proc/45 run dns installed pakfire pakfire/core pakfire/lists)) {
    mkdir "$tmp/$dir" or die "Could not create temporary directory $dir: $!";
}
write_fixture("$tmp/proc/41/stat", '41 (dhcpd) S 1');
write_fixture("$tmp/proc/41/status", "Name:\tdhcpd\nVmRSS:\t2048 kB");
write_fixture("$tmp/proc/42/stat", '42 (sshd) Z 1');
write_fixture("$tmp/proc/43/stat", '43 (openvpn) S 1');
write_fixture("$tmp/proc/43/status", "Name:\topenvpn\nVmRSS:\t4096 kB");
write_fixture("$tmp/proc/44/stat", '44 (front) S 1');
write_fixture("$tmp/proc/44/status", "Name:\tfront\nVmRSS:\t100 kB");
write_fixture("$tmp/proc/45/stat", '45 (front) S 1');
write_fixture("$tmp/proc/45/status", "Name:\tfront\nVmRSS:\t150 kB");
write_fixture("$tmp/run/openvpn-rw.pid", '43');
write_fixture("$tmp/run/suricata.pid", '41');
write_fixture("$tmp/run/dns1", '192.0.2.53');
write_fixture("$tmp/run/dns2", '2001:db8::53');
write_fixture("$tmp/dns/settings", "USE_ISP_NAMESERVERS='on'\nPROTO=TCP\nENABLE_SAFE_SEARCH=on\nENABLE_SAFE_SEARCH_YOUTUBE=off");
write_fixture("$tmp/dns/servers", "10,192.0.2.10,,disabled,\n3,192.0.2.3,resolver.example.test,enabled,Primary &quot;DNS&quot;, test");
write_fixture("$tmp/hosts", "# static hosts\non,192.0.2.3,local,example.test,on\noff,192.0.2.10,disabled,,off");
write_fixture("$tmp/installed/meta-core-upgrade-205", 'Release: 205');
write_fixture("$tmp/installed/meta-example", "ProgVersion: 2.1\nRelease: 7\nServices: front back missing bad;name");
write_fixture("$tmp/installed/meta-cli", "ProgVersion: 1.3\nRelease: 3");
write_fixture("$tmp/installed/meta-apcupsd", "ProgVersion: 3.14.14\nRelease: 1");
write_fixture("$tmp/system-release", 'IPFire 2.29 (x86_64) - core205');
write_fixture($ENV{IPFIRE_API_LOADAVG_FILE}, '0.25 1.50 2.75 1/100 1234');
write_fixture($ENV{IPFIRE_API_CPU_STAT_FILE}, 'cpu 100 20 30 400 50 6 7 8 9 10');
write_fixture($ENV{IPFIRE_API_CPUINFO_FILE}, "processor : 0\ncpu MHz : 1200.5\n\nprocessor : 1\ncpu MHz : 800.0\n");
write_fixture($ENV{IPFIRE_API_MEMINFO_FILE}, <<'MEMINFO');
MemTotal:       8192 kB
MemAvailable:   4096 kB
MemFree:        1024 kB
Buffers:         128 kB
Cached:         2048 kB
Shmem:           256 kB
SwapTotal:      2048 kB
SwapFree:       1536 kB
MEMINFO
write_fixture("$tmp/pakfire.settings", "TREE='testing'");
write_fixture("$tmp/pakfire/core/mine", '205');
write_fixture("$tmp/pakfire/lists/core-list.db", q($core_release = '206';));
write_fixture("$tmp/pakfire/lists/packages_list.db", <<'CATALOG');
-----BEGIN PGP SIGNED MESSAGE-----
Hash: SHA512

example;2.1;8;example addon
cli;1.3;3;
uninstalled;3.0;9;
-----BEGIN PGP SIGNATURE-----
-----END PGP SIGNATURE-----
CATALOG
write_fixture($ENV{IPFIRE_API_ADDONCTRL_FILE}, <<'ADDONCTRL');
#!/bin/sh
[ "$1" = "example" ] || exit 90
case "$2 $3" in
    'status front') printf '\033[32m%s\033[0m\n' 'front is running with Process ID(s) 44 45.' ;;
    'status back') printf '%s\n' 'back is not running'; exit 3 ;;
    'boot-status front') printf '%s\n' 'front enabled on boot' ;;
    'boot-status back') printf '%s\n' 'back disabled on boot' ;;
    'status missing'|'boot-status missing') exit 4 ;;
    *) exit 91 ;;
esac
ADDONCTRL
chmod 0700, $ENV{IPFIRE_API_ADDONCTRL_FILE} or die "Could not enable test addonctrl: $!";
write_fixture($ENV{IPFIRE_API_PPP_SETTINGS_FILE}, "PROFILENAME='VDSL 100'");
write_fixture($ENV{IPFIRE_API_RED_RESOLVER_FILE}, <<'RESOLVER');
#!/bin/sh
[ "$1" = "192.0.2.42" ] || exit 2
while [ ! -f "$0.release" ]; do sleep 0.05; done
printf '%s\n' 'gateway.example.test'
RESOLVER
chmod 0700, $ENV{IPFIRE_API_RED_RESOLVER_FILE} or die "Could not enable test RED resolver: $!";
write_fixture($ENV{IPFIRE_API_DHCP_LEASES_FILE}, <<'LEASES');
lease 192.0.2.10 {
  ends 1 2000/01/03 01:00:00;
  client-hostname "previous";
}
lease 192.0.2.11 {
  ends 1 2000/01/03 12:34:56;
  uid 0A:ff:00;
  set ClientHostName = "HOSTNAME=homeassistant";
}
lease 192.0.2.10 { # latest record
  starts 1 2000/01/03 09:50:00;
  ends never;
  cltt epoch 946894800; # UTC
  binding state active;
  next binding state free;
  rewind binding state active;
  hardware ethernet 02:AB:00:00:00:10;
  uid "\001\002b\002,~)";
  set ClientHostName = "HOSTNAME=fallback";
  on expiry or release {
    set example = "a}b#c"; # } not the end of the lease
  }
  client-hostname "test\"host";
}
lease 192.0.2.10 {
  client-hostname "incomplete";
LEASES
write_fixture("$tmp/red/iface", 'ppp0');
write_fixture("$tmp/ddns.config", "test.example,alpha,example.test,off,off,login,secret,on,\ntest.example,disabled,example.test,off,off,login,secret,off,");
write_fixture("$statistics/rx_bytes", '9007199254740993');
write_fixture("$statistics/tx_bytes", '0');
write_fixture("$tmp/net/red0/statistics/rx_bytes", '123');
write_fixture("$tmp/net/red0/statistics/tx_bytes", '456');
write_fixture("$tmp/net/green0/statistics/tx_bytes", '42');
mkdir "$tmp/net/red0/device" or die "Could not create NIC hardware fixture: $!";
write_fixture("$tmp/net/red0/address", '02:00:00:00:00:01');
write_fixture("$tmp/net/red0/mtu", '1500');
write_fixture("$tmp/net/red0/speed", '1000');
write_fixture("$tmp/net/red0/duplex", 'full');
write_fixture("$tmp/net/red0/carrier", '1');
write_fixture("$tmp/net/red0/operstate", 'up');
write_fixture("$tmp/net/red0/device/vendor", '0x8086');
write_fixture("$tmp/net/red0/device/device", '0x1539');
write_fixture($ENV{IPFIRE_API_ETHTOOL_FILE}, <<'ETHTOOL');
#!/bin/sh
case "$1" in
    -i) printf 'driver: igb\nversion: 6.18.64\nfirmware-version: 1.2.3\nbus-info: 0000:01:00.0\n' ;;
    *) printf ' Supported link modes: 100baseT/Full\n                       1000baseT/Full\n Supports auto-negotiation: Yes\n Auto-negotiation: on\n' ;;
esac
ETHTOOL
chmod 0700, $ENV{IPFIRE_API_ETHTOOL_FILE} or die "Could not enable test ethtool: $!";
make_path("$tmp/block/sda", "$tmp/ata1/disk", "$tmp/block/nvme0n1/device");
symlink "$tmp/ata1/disk", "$tmp/block/sda/device" or die "Cannot link SMART fixture: $!";
write_fixture($ENV{IPFIRE_API_SMARTCTL_FILE}, <<'SMARTCTL');
#!/bin/sh
[ "$*" = "-j -d sat -n standby,3,5 -H -A -l error /dev/sda" ] || exit 1
echo sample >> "$0.calls"
while [ ! -f "$0.release" ]; do sleep 0.05; done
printf '%s\n' '{"smart_status":{"passed":false},"temperature":{"current":38},"power_on_time":{"hours":125},"power_cycle_count":10,"ata_smart_error_log":{"summary":{"count":2}}}'
exit 8
SMARTCTL
chmod 0700, $ENV{IPFIRE_API_SMARTCTL_FILE} or die "Could not enable test smartctl: $!";
write_fixture($ENV{IPFIRE_API_SENSORS_FILE}, <<'SENSORS');
#!/bin/sh
[ "$*" = "-j" ] || exit 1
echo sample >> "$0.calls"
printf '%s\n' '{"coretemp-isa-0000":{"Adapter":"ISA adapter","Package id 0":{"temp1_input":43.5}}}'
SENSORS
chmod 0700, $ENV{IPFIRE_API_SENSORS_FILE} or die "Could not enable test sensors: $!";
write_fixture($ENV{IPFIRE_API_FIREINFO_FILE}, $json->encode({
    profile => {
        cpu => { arch => 'x86_64', model_string => 'Test CPU', count => 4 },
        system => { model => 'Test router', vendor => 'Test vendor', virtual => JSON::PP::false },
        network => { red => 1, green => 1, orange => 1, blue => 0 },
    },
}));
delete @ENV{qw(IPFIRE_API_HOST IPFIRE_API_ALLOWED_NETWORKS)};
open my $ethernet, '>', $ENV{IPFIRE_API_ETHERNET_SETTINGS_FILE} or die "Cannot create test settings: $!";
print {$ethernet} <<'SETTINGS';
CONFIG_TYPE=2
RED_DEV=red0
GREEN_DEV='green0@eth0'
BLUE_DEV=../invalid
GREEN_ADDRESS=127.0.0.1
GREEN_NETMASK=255.255.255.255
ORANGE_ADDRESS=127.0.0.2
ORANGE_NETMASK=255.255.255.255
SETTINGS
close $ethernet or die "Cannot close test settings: $!";
save_network_settings($ENV{IPFIRE_API_NETWORK_SETTINGS_FILE}, { network_zones => [qw(green orange)] });

sub add_client {
    open my $cli, '-|', $^X, 'bin/ipfire-api-clients.pl', 'add', @_
        or die "Could not start client tool: $!";
    my $token = <$cli> // '';
    close $cli or die "Could not add client";
    chomp $token;
    return $token;
}

my $first_token = add_client('first');
my $second_token = add_client('second');
my $burst_token = add_client('burst');
my $probe_token = add_client('probe', 'status');
my $log_path = "$tmp/daemon.log";
my $stderr_path = "$tmp/daemon.stderr";
$ENV{IPFIRE_API_LOG_FILE} = $log_path;
$ENV{IPFIRE_API_LOG_LEVEL} = 'INFO';
my $daemon_pid = open(my $daemon, '-|') // die "Could not fork daemon: $!";
if (!$daemon_pid) {
    open STDERR, '>', $stderr_path or die "Could not open daemon stderr: $!";
    exec $^X, 'bin/ipfire-api-daemon.pl' or die "Could not start daemon: $!";
}
END {
    local $?;
    if ($daemon_pid) {
        kill 'KILL', $daemon_pid;
        close $daemon;
    }
}

local $SIG{ALRM} = sub { die "Concurrency test timed out\n" };
alarm 60;

sub read_log_file {
    my ($path) = @_;
    open my $file, '<', $path or return '';
    return do { local $/; <$file> } // '';
}

my $log_offset = 0;
sub next_daemon_message {
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + 5;
    do {
        my $entries = read_log_file($log_path);
        while (substr($entries, $log_offset) =~ /\A([^\n]*\n)/) {
            my $line = $1;
            $log_offset += length($line);
            return $1 if $line =~ /\[INFO\] \[PID $daemon_pid\] (IPFire API v2 .*\n)\z/;
        }
        sleep 0.02;
    } while (clock_gettime(CLOCK_MONOTONIC) < $deadline);
    die "Timed out waiting for daemon log message: " . read_log_file($stderr_path) . "\n";
}

my $startup = next_daemon_message();
my ($port) = $startup =~ /listening on 127\.0\.0\.1:(\d+)/;
die "Daemon did not announce a port: $startup\n" unless $port;
my $orange_startup = next_daemon_message();
check($orange_startup eq "IPFire API v2 listening on 127.0.0.2:$port\n", 'both zones listen on the same port');

sub connect_tls {
    my (%overrides) = @_;
    return IO::Socket::SSL->new(
        PeerAddr => '127.0.0.1', PeerPort => $port, Timeout => 3,
        SSL_hostname => 'localhost', SSL_verifycn_name => 'localhost',
        SSL_verifycn_scheme => 'http', SSL_verify_mode => SSL_VERIFY_PEER,
        SSL_ca_file => $cert, %overrides,
    );
}

for my $version (qw(TLSv1_2 TLSv1_3)) {
    my $socket = connect_tls(SSL_version => $version);
    check(defined($socket), "$version connects with a trusted certificate and matching hostname");
    $socket->close() if $socket;
}
my $legacy = connect_tls(SSL_version => 'TLSv1_1', SSL_cipher_list => 'DEFAULT:@SECLEVEL=0');
check(!defined($legacy), 'TLS 1.1 is rejected');
$legacy->close() if $legacy;
my $wrong_name = connect_tls(SSL_verifycn_name => 'incorrect.example');
check(!defined($wrong_name) && IO::Socket::SSL::errstr() =~ /hostname/i, 'certificate hostname mismatch is rejected');
$wrong_name->close() if $wrong_name;
my $untrusted = connect_tls(SSL_ca_file => undef);
check(!defined($untrusted) && IO::Socket::SSL::errstr() =~ /certificate verify failed/i,
    'untrusted server certificate is rejected');
$untrusted->close() if $untrusted;

my $upgrade = join "\r\n", 'GET / HTTP/1.1', 'Host: localhost',
    'Connection: Upgrade', 'Upgrade: websocket', 'Sec-WebSocket-Version: 13',
    'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==', '';

sub read_bytes {
    my ($socket, $length) = @_;

    my $data = '';
    while (length($data) < $length) {
        $socket->sysread(my $chunk, $length - length($data)) or die "Incomplete reply";
        $data .= $chunk;
    }
    return $data;
}

sub request_upgrade {
    my ($token, $extra, $address) = @_;

    $address //= '127.0.0.1';
    my $socket = IO::Socket::SSL->new(
        LocalAddr => $address, PeerAddr => $address, PeerPort => $port, Timeout => 3,
        SSL_hostname => 'localhost', SSL_verifycn_name => 'localhost',
        SSL_verifycn_scheme => 'http', SSL_verify_mode => SSL_VERIFY_PEER,
        SSL_ca_file => $cert,
    ) or die IO::Socket::SSL::errstr();
    my $authorization = defined $token ? "Authorization: Bearer $token\r\n" : '';
    print {$socket} $upgrade, $authorization, "\r\n", $extra // '' or die "Could not send upgrade";
    my $headers = '';
    $headers .= read_bytes($socket, 1) until $headers =~ /\r\n\r\n\z/;
    return ($socket, $headers);
}

sub connect_websocket {
    my ($socket, $headers) = request_upgrade(@_);
    check($headers =~ /\AHTTP\/1\.1 101 / ? 1 : 0, 'WebSocket upgrade succeeds');
    return $socket;
}

sub api_request {
    my ($id, $method, $params) = @_;

    my $request = { id => $id, method => $method // 'system.ping' };
    $request->{params} = $params if defined $params;
    my $payload = $json->encode($request);
    my $mask = "\x01\x02\x03\x04";
    my $masked = $payload ^ substr($mask x int((length($payload) + 3) / 4), 0, length($payload));
    return pack('CC', 0x81, 0x80 | length($payload)) . $mask . $masked;
}

sub read_response {
    my ($socket, $id) = @_;

    my ($header, $length) = unpack('CC', read_bytes($socket, 2));
    check($header == 0x81, "$id receives a text frame");
    $length = unpack('n', read_bytes($socket, 2)) if $length == 126;
    return $json->decode(read_bytes($socket, $length));
}

sub check_pong {
    my ($socket, $id) = @_;

    my $response = read_response($socket, $id);
    my $expected = { id => $id, result => { pong => JSON::PP::true } };
    check($json->encode($response) eq $json->encode($expected), "$id receives the expected result");
}

my $blocked = IO::Socket::INET->new(
    LocalAddr => '127.0.0.2', PeerAddr => '127.0.0.1', PeerPort => $port, Timeout => 2,
) or die "Could not open TCP connection from the unlisted address: $!";
my $blocked_read = IO::Select->new($blocked);
my $blocked_bytes = $blocked_read->can_read(2) ? sysread($blocked, my $blocked_data, 1) : undef;
check(defined($blocked_bytes) && $blocked_bytes == 0, 'unlisted address is closed before TLS');
$blocked->close();

my $stalled = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port)
    or die "Could not open idle TCP connection: $!";
my $stalled_read = IO::Select->new($stalled);
my $first = connect_websocket($first_token, api_request('first'));
check_pong($first, 'first');
check(!$stalled_read->can_read(0), 'another client completed TLS and a request while the first handshake was pending');

my $partial = api_request('partial');
print {$first} substr($partial, 0, 4) or die "Could not send partial frame";
my $second = connect_websocket($second_token, api_request('second'));
check_pong($second, 'second');
my $orange = connect_websocket($second_token, api_request('orange'), '127.0.0.2');
check_pong($orange, 'orange');
my $topic = { event => 'system.info' };
my $subscriber = connect_websocket($second_token, api_request('watch', 'events.subscribe', $topic));
my $subscription = read_response($subscriber, 'subscribe');
check($json->encode($subscription) eq $json->encode({
    id => 'watch', result => { event => 'system.info', subscribed => JSON::PP::true },
}), 'subscription is acknowledged with the original request ID');
check($subscriber->pending() || IO::Select->new($subscriber)->can_read(2),
    'system.info sends its first snapshot immediately after acknowledging the subscription');
my $event = read_response($subscriber, 'initial system information');
check(exists($event->{data}{smart}) && !defined($event->{data}{smart}),
    'the initial system event does not wait for the SMART sampler');
write_fixture("$ENV{IPFIRE_API_SMARTCTL_FILE}.release", '1');
print {$first} substr($partial, 4) or die "Could not complete partial frame";
check_pong($first, 'partial');

check(scalar $stalled_read->can_read(7), 'stalled handshake reaches its deadline');
my $bytes_read = sysread($stalled, my $tail, 1);
check(defined($bytes_read) && $bytes_read == 0, 'timed-out connection closes');
print {$second} api_request('after-timeout') or die "Could not send another request";
check_pong($second, 'after-timeout');

my $archived_log = "$log_path.1";
rename $log_path, $archived_log or die "Could not rotate daemon log: $!";
symlink $archived_log, $log_path or die "Could not simulate an unusable log target: $!";
kill 'HUP', $daemon_pid or die "Could not signal daemon: $!";
my $reopen_deadline = clock_gettime(CLOCK_MONOTONIC) + 5;
while (read_log_file($archived_log) !~ /continuing with the previous log/
    && clock_gettime(CLOCK_MONOTONIC) < $reopen_deadline) {
    sleep 0.02;
}
check(read_log_file($archived_log) =~ /continuing with the previous log/,
    'a failed reopen is logged through the previous file handle');
unlink $log_path or die "Could not remove unusable log target: $!";
write_fixture($log_path, '');
$log_offset = 0;
kill 'HUP', $daemon_pid or die "Could not signal daemon: $!";
check(next_daemon_message() eq "IPFire API v2 log reopened\n", 'SIGHUP switches to the new log file');
print {$second} api_request('after-log-rotation') or die "Could not use the open WebSocket after log rotation";
check_pong($second, 'after-log-rotation');

print {$first} api_request('info', 'system.info') or die "Could not query system information";
my $info = read_response($first, 'info');
check(($info->{id} // '') eq 'info' && length($info->{result}{hostname} // ''),
    'monitoring client can read system information');
my $system = $info->{result};
my $sensors = $system->{sensors} // {};
check($json->encode($sensors) eq $json->encode({
    'coretemp-isa-0000' => { Adapter => 'ISA adapter', 'Package id 0' => { temp1_input => 43.5 } },
}) && $json->encode($event->{data}{sensors}) eq $json->encode($sensors),
    'system.info includes sensors -j data in requests and events');
{
    open my $calls, '<', "$ENV{IPFIRE_API_SENSORS_FILE}.calls" or die "Hardware sensors were not sampled: $!";
    my @calls = <$calls>;
    check(@calls == 1, 'the hardware sensor sample is shared between clients');
}
my $smart = $system->{smart} // {};
check(JSON::PP::is_bool($smart->{health}) && !$smart->{health}
    && $smart->{device} eq '/dev/sda' && $smart->{temperature} == 38
    && $smart->{power_on_hours} == 125 && $smart->{power_cycles} == 10
    && $smart->{errors} == 2 && $smart->{sampled_at} > 0,
    'system.info returns the cached SMART sample including a failed health assessment');
check($system->{smart_devices}{sda}{power_state} eq 'active'
    && $system->{smart_devices}{sda}{temperature} == 38
    && $system->{smart_devices}{nvme0n1}{power_state} eq 'unknown'
    && !defined($system->{smart_devices}{nvme0n1}{sampled_at}),
    'per-device SMART state is available without probing unsupported transports');
check(ref($system->{disk}{raid}) eq 'ARRAY' && !@{$system->{disk}{raid}},
    'system.info distinguishes no MD arrays from unavailable data');
check($system->{architecture} eq 'x86_64' && $system->{cpu_model} eq 'Test CPU'
    && $system->{cpu_count} == 4 && $system->{model} eq 'Test router'
    && $system->{vendor} eq 'Test vendor' && JSON::PP::is_bool($system->{virtual})
    && !$system->{virtual} && length($system->{kernel_version} // ''),
    'system.info reports Fireinfo hardware and the running kernel');
check(($system->{cpu}{idle} // -1) >= 0 && $system->{cpu}{total} >= $system->{cpu}{idle}
    && ($system->{memory}{total} // 0) >= 1024 && $system->{memory}{total} % 1024 == 0
    && ($system->{disk}{root}{total} // 0) > 0 && defined($system->{disk}{root}{use_percent})
    && exists($system->{disk}{sda}),
    'system.info reports cumulative CPU counters and byte counts for memory and the root filesystem');
check($json->encode($system->{disk}{sda}) eq $json->encode($system->{disk}{devices}{sda})
    && $system->{disk}{devices}{nvme0n1}{sectors_read} == 400,
    'system.info reports dynamic disk counters while retaining the legacy sda object');
my $expected_cpu = { total => 621, idle => 450, user => 100, nice => 20, system => 30,
    idle_raw => 400, iowait => 50, irq => 6, softirq => 7, steal => 8, guest => 9, guest_nice => 10 };
check($json->encode($system->{cpu}) eq $json->encode($expected_cpu)
    && $json->encode($event->{data}{cpu}) eq $json->encode($expected_cpu),
    'system.info reports all raw CPU counters while preserving legacy aggregate values');
check($json->encode($system->{cpu_frequency_mhz}) eq $json->encode({ '0' => 1200.5, '1' => 800 })
    && $json->encode($event->{data}{cpu_frequency_mhz}) eq $json->encode($system->{cpu_frequency_mhz}),
    'system.info reports frequencies per logical CPU in requests and events');
check($json->encode($system->{load_average}) eq $json->encode({ '1m' => 0.25, '5m' => 1.5, '15m' => 2.75 })
    && $json->encode($event->{data}{load_average}) eq $json->encode($system->{load_average}),
    'system.info reports numeric load averages in requests and events');
my $expected_memory = {
    total => 8192 * 1024, available => 4096 * 1024, free => 1024 * 1024,
    used => 4096 * 1024, use_percent => 50,
    buffers => 128 * 1024, cached => 2048 * 1024, shared => 256 * 1024,
    swap_total => 2048 * 1024, swap_free => 1536 * 1024, swap_used => 512 * 1024,
};
check($json->encode($system->{memory}) eq $json->encode($expected_memory)
    && $json->encode($event->{data}{memory}) eq $json->encode($expected_memory),
    'system.info reports RAM usage, shared memory and swap in requests and events');

print {$first} api_request('interfaces', 'network.interfaces') or die "Could not query network interfaces";
my $network = read_response($first, 'network interfaces');
my $configured_interfaces = $network->{result}{interfaces};
my $red_hardware = $configured_interfaces->{red};
check($red_hardware->{mac_address} eq '02:00:00:00:00:01' && $red_hardware->{speed_mbps} == 1000
    && $red_hardware->{mtu} == 1500 && $red_hardware->{duplex} eq 'full' && $red_hardware->{link_detected}
    && $red_hardware->{operstate} eq 'up' && $red_hardware->{vendor_id} eq '0x8086'
    && $red_hardware->{device_id} eq '0x1539',
    'network.interfaces reports NIC and link properties from sysfs');
check($red_hardware->{driver} eq 'igb' && $red_hardware->{driver_version} eq '6.18.64'
    && $red_hardware->{firmware_version} eq '1.2.3' && $red_hardware->{bus_info} eq '0000:01:00.0'
    && $red_hardware->{max_supported_speed_mbps} == 1000 && $red_hardware->{supports_auto_negotiation}
    && $red_hardware->{auto_negotiation}
    && join(' ', @{$red_hardware->{supported_link_modes}}) eq '100baseT/Full 1000baseT/Full'
    && !defined($configured_interfaces->{green}{driver}),
    'network.interfaces reports physical NIC capabilities and leaves missing hardware data unavailable');
check($json->encode($configured_interfaces->{green}{ipv4_addresses}) eq $json->encode([
    {address => '192.0.2.9', prefix_length => 24}, {address => '198.51.100.1', prefix_length => 24},
]) && $json->encode($configured_interfaces->{red}{ipv4_addresses}) eq '[]',
    'IPv4 addresses with prefixes are attached to the original physical zone interface');
for my $zone (qw(red green)) {
    my $details = $configured_interfaces->{$zone};
    $configured_interfaces->{$zone} = { map { $_ => $details->{$_} } qw(device rx_bytes tx_bytes) };
}
check($json->encode($network) eq $json->encode({
    id => 'interfaces',
    result => {
        red => JSON::PP::true, green => JSON::PP::true, orange => JSON::PP::true, blue => JSON::PP::false,
        interfaces => {
            red => { device => 'red0', rx_bytes => 123, tx_bytes => 456 },
            green => { device => 'green0', rx_bytes => undef, tx_bytes => 42 },
            orange => undef, blue => undef,
        },
    },
}), 'network.interfaces reports zone configuration and byte counters, including VLANs and missing counters');
print {$first} api_request('network-traffic', 'network.traffic') or die "Could not query network traffic";
my $network_traffic = read_response($first, 'network traffic');
check($json->encode($network_traffic) eq $json->encode({
    id => 'network-traffic',
    result => {
        interfaces => {
            red => { device => 'ppp0', rx_bytes => 9007199254740993, tx_bytes => 0 },
            green => { device => 'green0', rx_bytes => undef, tx_bytes => 42 },
            orange => undef, blue => undef,
        },
    },
}), 'network.traffic reports the active PPP device for RED and configured devices for the LAN zones');
write_fixture("$tmp/red/iface", 'red0');
print {$first} api_request('direct-wan-traffic', 'network.traffic') or die "Could not query direct WAN traffic";
my $direct_traffic = read_response($first, 'direct WAN traffic');
check(($direct_traffic->{id} // '') eq 'direct-wan-traffic'
    && $json->encode($direct_traffic->{result}{interfaces}{red})
        eq $json->encode({ device => 'red0', rx_bytes => 123, tx_bytes => 456 }),
    'network.traffic follows RED from PPP to a direct Ethernet connection');
write_fixture("$tmp/red/iface", 'ppp0');

check(!exists($event->{id}) && ($event->{event} // '') eq 'system.info'
    && $event->{data}{hostname} eq $info->{result}{hostname}
    && $event->{data}{uptime_seconds} <= $info->{result}{uptime_seconds}
    && $event->{data}{cpu_model} eq $system->{cpu_model}
    && $event->{data}{memory}{total} == $system->{memory}{total},
    'subscriber receives system information without issuing a request');
check(!$subscriber->pending() && !IO::Select->new($subscriber)->can_read(5.2),
    'system.info does not repeat on the five-second event interval');
write_fixture($ENV{IPFIRE_API_FIREINFO_FILE}, '{"profile":[]}');
print {$first} api_request('info-no-profile', 'system.info') or die "Could not query system information";
my $no_profile = read_response($first, 'system information without a usable Fireinfo profile');
check(($no_profile->{id} // '') eq 'info-no-profile'
    && length($no_profile->{result}{architecture} // '') && !defined($no_profile->{result}{cpu_model})
    && !defined($no_profile->{result}{virtual}),
    'system.info falls back to the kernel architecture when the Fireinfo profile is invalid');
{
    open my $calls, '<', "$ENV{IPFIRE_API_SMARTCTL_FILE}.calls" or die "SMART sampler did not run: $!";
    my @calls = <$calls>;
    check(@calls == 1 && $json->encode($no_profile->{result}{smart}) eq $json->encode($smart),
        'multiple requests reuse one SMART measurement');
}
check(!$orange->pending() && !IO::Select->new($orange)->can_read(0),
    'another connection with the same token does not receive the event');
my $red_topic = { event => 'red.status' };
print {$subscriber} api_request('watch-red', 'events.subscribe', $red_topic) or die "Could not subscribe to RED";
my $red_subscription = read_response($subscriber, 'RED subscription');
check($json->encode($red_subscription) eq $json->encode({
    id => 'watch-red', result => { event => 'red.status', subscribed => JSON::PP::true },
}), 'a connection can subscribe to system and RED events together');
my $red_initial = read_response($subscriber, 'initial RED state');
my $red_inactive = {
    status => 'disconnected', connected_since => undef, duration => 0, duration_text => '',
    profile => 'VDSL 100', external_ip => undef, external_hostname => undef,
    wan_device => undef, gateway_ip => undef, dyndns_names => ['alpha.example.test'],
};
check($json->encode($red_initial) eq $json->encode({
    event => 'red.status', data => $red_inactive,
}), 'RED subscription sends its initial state');
print {$subscriber} api_request('leave', 'events.unsubscribe', $topic) or die "Could not unsubscribe";
my $unsubscription = read_response($subscriber, 'unsubscribe');
check($json->encode($unsubscription) eq $json->encode({
    id => 'leave', result => { event => 'system.info', subscribed => JSON::PP::false },
}), 'unsubscribe is acknowledged');
check(!$subscriber->pending() && !IO::Select->new($subscriber)->can_read(5.2),
    'unsubscribed system and unchanged RED produce no duplicate notifications');

open my $active, '>', "$tmp/red/active" or die "Could not mark RED active: $!";
close $active or die "Could not close temporary RED marker: $!";
my $started_at = time() - 3661;
utime $started_at, $started_at, "$tmp/red/active" or die "Could not set temporary RED connection time: $!";
write_fixture("$tmp/red/local-ipaddress", '192.0.2.42');
sub route_fixture {
    my ($gateway) = @_;
    write_fixture("$tmp/ipv4-routes", join("\n",
        "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT",
        join(" ", 'ppp0', '00000000', sprintf('%08X', unpack('L', pack('C4', split(/\./, $gateway)))),
            '0003', 0, 0, 0, '00000000', 0, 0, 0)));
}
route_fixture('192.0.2.1');
my $connected_since = (stat "$tmp/red/active")[9];
my $connected = read_response($subscriber, 'RED connected');
my $connected_data = {
    %$red_inactive, status => 'connected', connected_since => $connected_since,
    external_ip => '192.0.2.42', wan_device => 'ppp0', gateway_ip => '192.0.2.1',
};
check($connected->{data}{duration} >= 3661 && $connected->{data}{duration_text} =~ /\A1h 1m [0-9]+s\z/,
    'RED reports the elapsed connection time and the formatted duration');
delete @{$connected_data}{qw(duration duration_text)};
delete @{$connected->{data}}{qw(duration duration_text)};
check($json->encode($connected) eq $json->encode({
    event => 'red.status', data => $connected_data,
}), 'RED stays subscribed after system unsubscribe and announces activation');
print {$subscriber} api_request('red-query', 'red.status') or die "Could not query RED";
my $red_query = read_response($subscriber, 'RED query while DNS is pending');
check($red_query->{id} eq 'red-query' && $red_query->{result}{external_ip} eq '192.0.2.42'
        && !defined($red_query->{result}{external_hostname}),
    'red.status answers directly while reverse DNS is pending');
write_fixture("$tmp/resolve-red.release", '');
my $resolved = read_response($subscriber, 'RED hostname');
check($resolved->{event} eq 'red.status' && $resolved->{data}{external_hostname} eq 'gateway.example.test',
    'RED publishes a change when reverse DNS completes');

# Keep the other connections alive across the remaining event polling intervals.
for my $connection ([$first, 'first'], [$second, 'second'], [$orange, 'orange']) {
    my ($socket, $name) = @$connection;
    my $id = "$name-keepalive";
    print {$socket} api_request($id) or die "Could not keep $name connection open";
    check_pong($socket, $id);
}

write_fixture("$tmp/ddns.config", "test.example,beta,example.test,off,off,login,secret,on,");
my $ddns_change = read_response($subscriber, 'RED DynDNS change');
check($ddns_change->{event} eq 'red.status'
    && $json->encode($ddns_change->{data}{dyndns_names}) eq $json->encode(['beta.example.test'])
    && $ddns_change->{data}{external_hostname} eq 'gateway.example.test'
    && $ddns_change->{data}{gateway_ip} eq '192.0.2.1'
    && $ddns_change->{data}{connected_since} == $connected_since,
    'RED publishes a changed DynDNS name without a connection change or leaking credentials');
write_fixture("$tmp/ddns.config", "test.example,alpha,example.test,off,off,login,secret,on,");
route_fixture('192.0.2.2');
my $gateway_change = read_response($subscriber, 'RED gateway change');
check($gateway_change->{event} eq 'red.status' && $gateway_change->{data}{gateway_ip} eq '192.0.2.2',
    'RED publishes changed gateway without a change of external address or connection time');

mkdir "$tmp/proc/123" or die "Could not create test process: $!";
write_fixture("$tmp/proc/123/stat", '123 (pppd) S 1');
write_fixture("$tmp/red/keepconnected", '');
unlink "$tmp/red/active" or die "Could not clear temporary RED marker: $!";
my $connecting = read_response($subscriber, 'RED connecting');
check($json->encode($connecting) eq $json->encode({
    event => 'red.status', data => { %$red_inactive, status => 'connecting' },
}), 'RED reports connecting when pppd is running, without stale WAN details');
unlink "$tmp/proc/123/stat" or die "Could not clear test process: $!";
my $disconnected = read_response($subscriber, 'RED disconnected');
check($json->encode($disconnected) eq $json->encode($red_initial), 'RED announces deactivation');
print {$subscriber} api_request('leave-red', 'events.unsubscribe', $red_topic) or die "Could not unsubscribe from RED";
my $red_unsubscription = read_response($subscriber, 'RED unsubscribe');
check(($red_unsubscription->{id} // '') eq 'leave-red' && !$red_unsubscription->{result}{subscribed},
    'RED unsubscribe is acknowledged');
print {$subscriber} api_request('invalid-topic', 'events.subscribe', { event => 'unsupported' })
    or die "Could not send invalid event request";
my $unknown_topic = read_response($subscriber, 'invalid event');
check(($unknown_topic->{error}{code} // '') eq 'invalid_params', 'unknown event is rejected');

my $traffic = { rx_bytes => 9007199254740993, tx_bytes => 0 };
print {$subscriber} api_request('traffic', 'red.traffic') or die "Could not request RED traffic";
my $traffic_reply = read_response($subscriber, 'RED traffic');
check($json->encode($traffic_reply) eq $json->encode({ id => 'traffic', result => $traffic }),
    'red.traffic returns exact cumulative counters, including zero');

my $traffic_topic = { event => 'red.traffic' };
print {$subscriber} api_request('watch-traffic', 'events.subscribe', $traffic_topic)
    or die "Could not subscribe to RED traffic";
my $traffic_ack = read_response($subscriber, 'RED traffic subscription');
check($json->encode($traffic_ack) eq $json->encode({
    id => 'watch-traffic', result => { event => 'red.traffic', subscribed => JSON::PP::true },
}), 'RED traffic subscription is acknowledged');
my $first_sample = read_response($subscriber, 'initial RED traffic');
check($json->encode($first_sample) eq $json->encode({ event => 'red.traffic', data => $traffic }),
    'RED traffic event sends the initial counters');
write_fixture("$statistics/tx_bytes", '128');
my $next_sample = read_response($subscriber, 'next RED traffic sample');
check($json->encode($next_sample) eq $json->encode({
    event => 'red.traffic', data => { %$traffic, tx_bytes => 128 },
}), 'RED traffic reports updated counters without a request');
print {$subscriber} api_request('leave-traffic', 'events.unsubscribe', $traffic_topic)
    or die "Could not unsubscribe from RED traffic";
my $traffic_unsubscription = read_response($subscriber, 'RED traffic unsubscribe');
check(($traffic_unsubscription->{id} // '') eq 'leave-traffic' && !$traffic_unsubscription->{result}{subscribed},
    'RED traffic can be unsubscribed');

unlink "$statistics/rx_bytes" or die "Could not remove temporary RED receive counter: $!";
print {$subscriber} api_request('traffic-unavailable', 'red.traffic')
    or die "Could not request unavailable RED counters";
my $unavailable_traffic = read_response($subscriber, 'unavailable RED traffic');
check($json->encode($unavailable_traffic) eq $json->encode({
    id => 'traffic-unavailable', result => { rx_bytes => undef, tx_bytes => undef },
}), 'an unavailable RED counter is reported as null, distinct from zero');

my $all_topics = { event => '*' };
print {$subscriber} api_request('watch-all', 'events.subscribe', $all_topics)
    or die "Could not subscribe to all events";
my $all_ack = read_response($subscriber, 'all events subscription');
check($json->encode($all_ack) eq $json->encode({
    id => 'watch-all', result => { event => '*', subscribed => JSON::PP::true },
}), 'wildcard subscription is acknowledged');
my %wildcard_events;
for (1 .. 20) {
    my $response = read_response($subscriber, 'wildcard event');
    $wildcard_events{$response->{event} // ''} = $response->{data};
    last if keys(%wildcard_events) >= 19;
}
check(join(',', sort keys %wildcard_events) eq 'addons.status,backups.list,certificates.status,dhcp.leases,network.conntrack,network.dns,network.gateway_latency,network.hosts,network.interfaces,network.neighbors,network.routes,network.traffic,network.traffic_volume,network.vlans,red.status,red.traffic,services.status,system.info,updates.status',
    'wildcard delivers every registered monitoring event under its own name');
check(exists($wildcard_events{'network.traffic_volume'}{interfaces}) && !defined($wildcard_events{'network.traffic_volume'}{interfaces}),
    'unavailable vnStat database is null, not zero traffic');
print {$subscriber} api_request('leave-all', 'events.unsubscribe', $all_topics)
    or die "Could not unsubscribe from all events";
my $all_unsubscription;
do {
    $all_unsubscription = read_response($subscriber, 'all events unsubscribe');
} while exists $all_unsubscription->{event};
check($json->encode($all_unsubscription) eq $json->encode({
    id => 'leave-all', result => { event => '*', subscribed => JSON::PP::false },
}), 'wildcard unsubscribe is acknowledged');

my $vlans = $wildcard_events{'network.vlans'}{vlans};
check($json->encode($vlans) eq $json->encode([{
    zone => 'green', vlan_id => 25, mac_address => '02:00:00:00:00:02',
    parent_device => 'red0', parent_mac_address => '02:00:00:00:00:01',
    zone_device => 'green0', zone_interface_present => JSON::PP::true,
}]), 'VLANs join the zone settings and parent MAC against sysfs');
my $neighbors = $wildcard_events{'network.neighbors'}{neighbors};
check($json->encode($neighbors) eq $json->encode([{
    address => '192.0.2.9', device => 'green0', mac_address => '12:34:56:78:9a:bc', state => 'stale',
}]), 'neighbors report current kernel IPv4 entries');
my $ct = $wildcard_events{'network.conntrack'};
check($ct->{count} == 1234 && $ct->{limit} == 262144,
    'conntrack event preserves current entry count and configured limit');
my $expected_ct_breakdown = {total => 2, by_protocol => {tcp => 1, udp => 1},
    by_family => {ipv4 => 1, ipv6 => 1}, tcp_states => {ESTABLISHED => 1},
    reply_status => {reply_seen => 1, unreplied => 1}};
my $ct_breakdown = $ct->{breakdown};
check(ref($ct_breakdown) eq 'HASH' && defined($ct_breakdown->{sampled_at})
    && $json->encode({map { $_ => $ct_breakdown->{$_} } grep { $_ ne 'sampled_at' } keys %$ct_breakdown})
        eq $json->encode($expected_ct_breakdown), 'conntrack event contains only aggregated snapshot data');
print {$subscriber} api_request('conntrack-query', 'network.conntrack') or die "Could not query conntrack";
my $ct_query = read_response($subscriber, 'conntrack query');
check($json->encode($ct_query->{result}{breakdown}) eq $json->encode($ct_breakdown),
    'network.conntrack method returns the same cached aggregate');
my $gateway_latency = $wildcard_events{'network.gateway_latency'};
check($gateway_latency->{telemetry}{loss_percent} == 100
    && !defined($gateway_latency->{telemetry}{latency_ms})
    && !defined($gateway_latency->{method}), 'gateway event retains original loss while RED is offline');
print {$subscriber} api_request('gateway-query', 'network.gateway_latency') or die "Could not query gateway latency";
my $gateway_query = read_response($subscriber, 'gateway query');
check($gateway_query->{result}{telemetry}{loss_percent} == 100
    && !defined($gateway_query->{result}{method}), 'gateway diagnostic is queryable over WebSocket');
my $routes = $wildcard_events{'network.routes'};
my $expected_routes = {
    routes => [{ type => 'unicast', destination => 'default', via => '192.0.2.1', device => 'red0',
        protocol => 'static', scope => undef, source => undef, metric => 10, table => 'main',
        flags => ['linkdown', 'onlink'] }],
    ipsec_routes => [],
};
check($json->encode($routes) eq $json->encode($expected_routes),
    'routes report kernel flags and an absent IPsec table as empty');
print {$subscriber} api_request('routes-query', 'network.routes') or die "Could not query routes";
my $routes_query = read_response($subscriber, 'routes query');
check($json->encode($routes_query->{result}) eq $json->encode($expected_routes),
    'network.routes request reports the same route flags as the event');
print "# Routes returned: ", $json->encode($routes), "\n"
    if $json->encode($routes) ne $json->encode($expected_routes);
my $filesystems = $wildcard_events{'system.info'}{disk}{filesystems};
check($filesystems->{'/' }{inodes}{used} == 500 && $filesystems->{'/boot'}{filesystem_type} eq 'vfat'
    && !defined($filesystems->{'/boot'}{inodes}{total}),
    'system.info reports cached local filesystem space and inode usage');
my $certificates = $wildcard_events{'certificates.status'};
my $vpn_clients = $certificates->{openvpn}{clients};
check($certificates->{apache}{status} eq 'unavailable'
    && ref($vpn_clients) eq 'ARRAY'
    && join(',', map { "$_->{common_name}=$_->{status}" } @$vpn_clients)
        eq 'client=valid,revoked=revoked,expired=expired'
    && $vpn_clients->[0]{not_after} eq '2049-12-31T12:00:00Z',
    'certificates exclude the OpenVPN server by serial and report states and expiry');
my $backups = $wildcard_events{'backups.list'};
check(@{$backups->{system}} == 1 && $backups->{system}[0]{filename} eq 'system.ipf'
    && $backups->{system}[0]{size_bytes} == -s "$tmp/backup/system.ipf"
    && $backups->{system}[0]{modified_at} == (stat "$tmp/backup/system.ipf")[9]
    && $backups->{addons}[0]{addon} eq 'example'
    && $backups->{addons_available}[0] eq 'example'
    && $backups->{isos}[0]{filename} eq 'ipfire-2026-11-30-10:35.iso',
    'backup inventory reports archive metadata and skips symlinks');

my $services = $wildcard_events{'services.status'}{services};
check($services->{dhcp} && !$services->{ssh} && $services->{ovpn_roadwarrior} && !$services->{ips},
    'system services use process state and matching PID files');
my $service_rss = $wildcard_events{'services.status'}{rss_bytes};
check($service_rss->{dhcp} == 2048 * 1024 && $service_rss->{ovpn_roadwarrior} == 4096 * 1024
    && $service_rss->{ssh} == 0 && $service_rss->{ips} == 0,
    'system services report resident bytes without changing running flags');
my $expected_addons = { addons => {
    example => { version => '2.1', release => 7, running => JSON::PP::true,
        services => { front => JSON::PP::true, back => JSON::PP::false, missing => undef },
        rss_bytes => { front => 250 * 1024, back => 0, missing => undef },
        autostart => { front => JSON::PP::true, back => JSON::PP::false, missing => undef } },
    cli => { version => '1.3', release => 3, running => undef, services => {}, rss_bytes => {}, autostart => {} },
    apcupsd => { version => '3.14.14', release => 1, running => undef, services => {}, rss_bytes => {}, autostart => {},
        ups => { status => 'ONLINE', ups_name => 'lab', model => 'test UPS',
            battery_charge_percent => 100, runtime_minutes => 14.5, load_percent => 23 } },
} };
check($json->encode($wildcard_events{'addons.status'}) eq $json->encode($expected_addons),
    'add-on events report packages, versions, service states, RSS, autostart and UPS readings');
my $updates = $wildcard_events{'updates.status'};
my $core = { version => '2.29', installed_release => 205, available_release => 206 };
check($updates->{pakfire_version} =~ /\A2\.29\.1-/ && $json->encode($updates->{core}) eq $json->encode($core)
        && $updates->{core_update} && $updates->{package_updates} == 1
        && $updates->{operation}{status} eq 'idle' && !$updates->{reboot_required}
        && $json->encode($updates->{available}) eq $json->encode([
            { type => 'core', name => 'core', %$core },
            { type => 'package', name => 'example', installed_version => '2.1', available_version => '2.1',
                installed_release => 7, available_release => 8 },
        ]), 'Pakfire reports core and installed package updates, including release-only changes');
my @dns_servers = (
    { id => 3, address => '192.0.2.3', source => 'manual', enabled => JSON::PP::true,
        tls_hostname => 'resolver.example.test', remark => 'Primary "DNS", test' },
    { id => 10, address => '192.0.2.10', source => 'manual', enabled => JSON::PP::false },
    { id => 'isp1', address => '192.0.2.53', source => 'isp', enabled => JSON::PP::true },
    { id => 'isp2', address => '2001:db8::53', source => 'isp', enabled => JSON::PP::true },
);
check($json->encode($wildcard_events{'network.dns'}) eq $json->encode({
    settings => { use_isp_nameservers => JSON::PP::true, protocol => 'TCP',
        enable_safe_search => JSON::PP::true, enable_safe_search_youtube => JSON::PP::false },
    configured_servers => \@dns_servers, enabled_servers => [@dns_servers[0, 2, 3]],
}), 'DNS reports settings and separates configured and enabled resolvers');
check($json->encode($wildcard_events{'network.hosts'}) eq $json->encode({ hosts => [
    { ip_address => '192.0.2.3', hostname => 'local', fqdn => 'local.example.test',
        domain => 'example.test', enabled => JSON::PP::true, ptr_enabled => JSON::PP::true },
    { ip_address => '192.0.2.10', hostname => 'disabled', fqdn => 'disabled',
        enabled => JSON::PP::false, ptr_enabled => JSON::PP::false },
] }), 'static hosts include disabled entries and report their PTR setting');
for my $method (qw(services.status addons.status updates.status network.dns network.hosts network.conntrack)) {
    print {$first} api_request('status', $method) or die "Could not query $method";
    my $response = read_response($first, $method);
    check($json->encode($response) eq $json->encode({ id => 'status', result => $wildcard_events{$method} }),
        "$method method and event agree");
}
write_fixture("$tmp/pakfire_lock", '');
write_fixture("$tmp/run/need_reboot", '');
print {$first} api_request('updates-running', 'updates.status') or die "Could not query running Pakfire";
my $running = read_response($first, 'running Pakfire');
check(($running->{id} // '') eq 'updates-running' && $running->{result}{reboot_required}
    && $json->encode($running->{result}{operation}) eq $json->encode({
        status => 'running', started_at => (stat "$tmp/pakfire_lock")[9],
    }), 'Pakfire busy and reboot markers are reflected on demand');

print {$subscriber} api_request('leases', 'dhcp.leases') or die "Could not query DHCP leases";
my $leases = read_response($subscriber, 'DHCP leases');
my $event_leases = $wildcard_events{'dhcp.leases'} // {};
check($json->encode($event_leases) eq $json->encode($leases->{result}),
    'DHCP event and method provide the same complete dataset');
my ($current_lease, $expired_lease) = @{$leases->{result}{leases}};
my @expected_lease_lines = split /\n/, <<'LEASE';
lease 192.0.2.10 { # latest record
  starts 1 2000/01/03 09:50:00;
  ends never;
  cltt epoch 946894800; # UTC
  binding state active;
  next binding state free;
  rewind binding state active;
  hardware ethernet 02:AB:00:00:00:10;
  uid "\001\002b\002,~)";
  set ClientHostName = "HOSTNAME=fallback";
  on expiry or release {
    set example = "a}b#c"; # } not the end of the lease
  }
  client-hostname "test\"host";
}
LEASE
check($json->encode($current_lease->{lease_lines}) eq $json->encode(\@expected_lease_lines),
    'DHCP preserves the latest complete record as individual lines without line endings');
delete $_->{lease_lines} for ($current_lease, $expired_lease);
my $expected_leases = { leases => [
    {
        ip_address => '192.0.2.10', mac_address => '02:ab:00:00:00:10', hostname => 'test"host',
        uid_hex => '01:02:62:02:2c:7e:29',
        expires_at => undef, expires_never => JSON::PP::true, status => 'active', expired => JSON::PP::false,
        starts_at => '2000-01-03T09:50:00Z', last_client_transaction_at => '2000-01-03T10:20:00Z',
        binding_state => 'active', next_binding_state => 'free', rewind_binding_state => 'active',
    }, {
        ip_address => '192.0.2.11', mac_address => undef, hostname => 'homeassistant',
        uid_hex => '0a:ff:00',
        expires_at => '2000-01-03T12:34:56Z', expires_never => JSON::PP::false, status => 'expired', expired => JSON::PP::true,
        starts_at => undef, last_client_transaction_at => undef,
        binding_state => undef, next_binding_state => undef, rewind_binding_state => undef,
    },
] };
check($json->encode($leases) eq $json->encode({ id => 'leases', result => $expected_leases }),
    'DHCP parses lease fields, normalizes UIDs and falls back to ClientHostName');
unlink $ENV{IPFIRE_API_DHCP_LEASES_FILE} or die "Could not remove test lease file: $!";
print {$subscriber} api_request('leases-unavailable', 'dhcp.leases') or die "Could not query unavailable DHCP leases";
my $unavailable_leases = read_response($subscriber, 'unavailable DHCP leases');
check($json->encode($unavailable_leases) eq $json->encode({ id => 'leases-unavailable', result => { leases => undef } }),
    'a missing lease file is reported as null');

my (undef, $missing_token) = request_upgrade(undef);
check($missing_token =~ /\AHTTP\/1\.1 401 / ? 1 : 0, 'upgrade without a token is rejected');
my $invalid_credential = 'first.' . ('0' x 64);
my (undef, $invalid_token) = request_upgrade($invalid_credential);
check($invalid_token =~ /\AHTTP\/1\.1 401 / ? 1 : 0, 'upgrade with an invalid token is rejected');

my $burst_green = connect_websocket($burst_token);
my $burst_orange = connect_websocket($burst_token, undef, '127.0.0.2');
my @green_ids = map { "burst-green-$_" } 1 .. 8;
my @orange_ids = map { "burst-orange-$_" } 1 .. 8;
print {$burst_green} map { api_request($_) } @green_ids or die "Could not send GREEN burst";
print {$burst_orange} map { api_request($_) } @orange_ids or die "Could not send ORANGE burst";

my ($accepted, $limited) = (0, 0);
for my $batch ([$burst_green, @green_ids], [$burst_orange, @orange_ids]) {
    my ($socket, @ids) = @$batch;
    for my $id (@ids) {
        my $response = read_response($socket, $id);
        next unless ($response->{id} // '') eq $id;
        if (($response->{error}{code} // '') eq 'rate_limited') {
            ++$limited;
        } elsif ($response->{result}{pong}) {
            ++$accepted;
        }
    }
}
check($accepted >= 10 && $limited > 0 && $accepted + $limited == 16,
    'the two connections share a request allowance and preserve request IDs');
print {$second} api_request('other-token') or die "Could not check the other token";
check_pong($second, 'other-token');

sleep 0.6;
print {$burst_orange} api_request('after-refill') or die "Could not retry after refill";
check_pong($burst_orange, 'after-refill');

my $status_client = connect_websocket($probe_token, api_request('status-ping'));
check_pong($status_client, 'status-ping');
print {$status_client} api_request('status-read-denied', 'red.traffic') or die "Could not check status permissions";
check((read_response($status_client, 'status read denial')->{error}{code} // '') eq 'access_denied',
    'status cannot read RED traffic');
print {$status_client} api_request('status-subscribe-denied', 'events.subscribe', $traffic_topic)
    or die "Could not check status subscription permissions";
check((read_response($status_client, 'status subscription denial')->{error}{code} // '') eq 'access_denied',
    'status cannot subscribe to RED traffic');
print {$status_client} api_request('status-wildcard', 'events.subscribe', $all_topics)
    or die "Could not subscribe to status events";
check(read_response($status_client, 'status wildcard')->{result}{subscribed}, 'status can subscribe using a wildcard');
check((read_response($status_client, 'status event')->{event} // '') eq 'system.info',
    'status wildcard starts with the only permitted event');
check(!$status_client->pending() && !IO::Select->new($status_client)->can_read(0.2),
    'status wildcard does not emit other initial events');

system($^X, 'bin/ipfire-api-clients.pl', 'set-permissions', 'probe', 'status.read', 'monitoring.read') == 0
    or die "Could not promote the status client";
print {$status_client} api_request('promoted-subscription', 'events.subscribe', $traffic_topic)
    or die "Could not subscribe after role change";
check(read_response($status_client, 'promoted subscription')->{result}{subscribed},
    'an open connection can subscribe after promotion');
check((read_response($status_client, 'permitted traffic event')->{event} // '') eq 'red.traffic',
    'the promoted client receives a RED traffic event');
system($^X, 'bin/ipfire-api-clients.pl', 'set-permissions', 'probe', 'status.read') == 0
    or die "Could not reduce the monitoring permissions";
check(!$status_client->pending() && !IO::Select->new($status_client)->can_read(5.2),
    'reducing permissions removes a disallowed subscription on an open connection');
$status_client->close();

system($^X, 'bin/ipfire-api-clients.pl', 'revoke', 'first') == 0 or die "Could not revoke first client";
print {$first} api_request('revoked', 'system.info') or die "Could not check revoked client";
my $denied = read_response($first, 'revoked');
check(($denied->{id} // '') eq 'revoked'
    && ($denied->{error}{code} // '') eq 'access_denied', 'revocation takes effect on an open connection');
my (undef, $revoked_token) = request_upgrade($first_token);
check($revoked_token =~ /\AHTTP\/1\.1 401 / ? 1 : 0, 'revoked token cannot open a new connection');
print {$second} api_request('still-authorized') or die "Could not check second client";
check_pong($second, 'still-authorized');

save_network_settings($ENV{IPFIRE_API_NETWORK_SETTINGS_FILE}, { network_zones => ['green'] });
check(next_daemon_message() eq "IPFire API v2 network settings applied\n", 'daemon reloads saved zones without a restart');
check(next_daemon_message() eq "IPFire API v2 listening on 127.0.0.1:$port\n", 'GREEN keeps its address and port');
check(!$orange->sysread(my $orange_tail, 1), 'the removed zone connection is closed');

my $occupied = IO::Socket::INET->new(
    LocalAddr => '127.0.0.2', LocalPort => $port, Listen => 1, ReuseAddr => 1,
);
check(defined($occupied), 'the daemon releases the removed zone listener');
die "Could not reserve the removed zone address: $!" unless $occupied;
save_network_settings($ENV{IPFIRE_API_NETWORK_SETTINGS_FILE}, { network_zones => [qw(green orange)] });
sleep 1.2;
my $green = connect_websocket($second_token, api_request('green-after-failed-reload'));
check_pong($green, 'green-after-failed-reload');
$occupied->close();

check(next_daemon_message() eq "IPFire API v2 network settings applied\n", 'daemon retries the new zone after a bind failure');
check(next_daemon_message() eq "IPFire API v2 listening on 127.0.0.1:$port\n", 'GREEN still listens after adding ORANGE');
check(next_daemon_message() eq "IPFire API v2 listening on 127.0.0.2:$port\n", 'ORANGE is active again on the same port');

my $closing = connect_websocket($second_token);
my $closing_port = $closing->sockport();
print {$closing} pack('CCa4', 0x88, 0x80, 'mask') or die "Could not send close frame";
check(read_bytes($closing, 2) eq pack('CC', 0x88, 0), 'the daemon acknowledges a normal WebSocket close');
$closing->close();

my $reloaded = connect_websocket($second_token, api_request('orange-after-reload'), '127.0.0.2');
check_pong($reloaded, 'orange-after-reload');

kill 'TERM', $daemon_pid or die "Could not signal daemon: $!";
my $shutdown = next_daemon_message();
check($shutdown eq "IPFire API v2 stopped\n", 'daemon reports an orderly shutdown');
my $closed = close $daemon;
$daemon_pid = undef;
check($closed, 'daemon exits successfully on SIGTERM');
my $client_read = $reloaded->sysread(my $last, 1);
check(!$client_read, 'the active WebSocket connection is closed');
my $rebound = IO::Socket::INET->new(
    LocalAddr => '127.0.0.1', LocalPort => $port, Listen => 1, ReuseAddr => 1,
);
check(defined $rebound, 'the listening port can be reused');

my $archive = read_log_file($archived_log);
check($archive =~ /TLS handshake failed: timed out/, 'handshake timeout remains visible in the archived log');
check($archive !~ /log reopened|API v2 stopped/, 'later log entries are written only to the new file');
my $log = $archive . read_log_file($log_path) . read_log_file($stderr_path);
my @connected = $log =~ /\[INFO\] [^\n]*WebSocket client connected: client=second peer=127\.0\.0\.1:$closing_port$/mg;
my @disconnected = $log =~ /\[INFO\] [^\n]*WebSocket client disconnected: client=second peer=127\.0\.0\.1:$closing_port reason=connection ended$/mg;
check(@connected == 1 && @disconnected == 1, 'a successful connection and normal close are each logged once');
check($log =~ /\[WARN\] [^\n]*TCP connection rejected: peer=127\.0\.0\.2:[0-9]+ listener=127\.0\.0\.1 reason=network policy/,
    'a network-policy rejection is logged before TLS');
my @auth_rejections = $log =~ /\[WARN\] [^\n]*WebSocket upgrade rejected: peer=127\.0\.0\.1:[0-9]+ status=401 reason=authentication failed/g;
check(@auth_rejections == 3, 'missing, invalid and revoked credentials are logged as authentication failures');
my @credentials = ($first_token, $second_token, $burst_token, $probe_token, $invalid_credential);
my @sensitive = (@credentials, map { sha256_hex($_) } @credentials);
check(!grep({ index($log, $_) >= 0 } @sensitive), 'daemon logs contain no test tokens or token digests');

alarm 0;
print "1..$checks\n";
exit($failures ? 1 : 0);
