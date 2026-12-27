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
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use Test::More;
use JSON::PP ();
use IPFire::API::Services qw(services_status);

my $dir = tempdir(CLEANUP => 1);
my $proc = "$dir/proc";
my $run = "$dir/run";
local $ENV{IPFIRE_API_PROC_DIRECTORY} = $proc;
local $ENV{IPFIRE_API_PID_DIRECTORY} = $run;
sub write_fixture {
    my ($path, $value) = @_;
    open my $file, '>', $path or die "Cannot write $path: $!";
    print {$file} $value;
    close $file or die "Cannot close $path: $!";
}
sub process {
    my ($pid, $name, $state, $rss) = @_;
    make_path("$proc/$pid");
    write_fixture("$proc/$pid/stat", "$pid ($name) $state 1\n");
    write_fixture("$proc/$pid/status", "Name:\t$name\n" . (defined($rss) ? "VmRSS:\t$rss kB\n" : ''));
}
is_deeply(services_status(), { services => undef, rss_bytes => undef }, 'missing proc directory is unavailable');
make_path($proc, $run);
process(101, 'httpd', 'S', 120);
process(102, 'httpd', 'R', 80);
process(103, 'httpd', 'Z', 999);
process(104, 'dhcpd', 'S', 50);
process(105, 'ntpd', 'S', undef);
process(106, 'openvpn', 'S', 256);
process(107, 'openvpn', 'S', 888);
write_fixture("$run/openvpn-rw.pid", "106\n106\n104\n");
write_fixture("$run/suricata.pid", "104\n");
my $sample = services_status();
ok($sample->{services}{web_server}, 'web server runs');
is($sample->{rss_bytes}{web_server}, 200 * 1024, 'sums all running matching processes and excludes zombies');
is($sample->{rss_bytes}{dhcp}, 50 * 1024, 'RSS reports bytes');
ok(!$sample->{services}{ssh}, 'stopped service remains false');
is($sample->{rss_bytes}{ssh}, 0, 'stopped service reports zero');
ok($sample->{services}{ntp}, 'RSS unavailable does not change running state');
is($sample->{rss_bytes}{ntp}, undef, 'missing RSS is unknown rather than zero');
ok($sample->{services}{ovpn_roadwarrior}, 'validated PID file identifies running OpenVPN');
is($sample->{rss_bytes}{ovpn_roadwarrior}, 256 * 1024, 'PID file excludes unrelated, duplicate and other tunnel processes');
ok(!$sample->{services}{ips}, 'stale mismatched PID is not running');
is($sample->{rss_bytes}{ips}, 0, 'stale PID contributes no RSS');
process(108, 'httpd', 'S', undef);
is(services_status()->{rss_bytes}{web_server}, undef, 'missing RSS in one process does not report a misleading partial sum');
write_fixture("$proc/104/status", "Name:\tother\nVmRSS:\t20 kB\n");
is(services_status()->{rss_bytes}{dhcp}, undef, 'name mismatch during sampling rejects the RSS');
process(109, 'Suricata-Main', 'S', 512);
write_fixture("$run/suricata.pid", "109\n");
ok(services_status()->{services}{ips}, 'recognizes Suricata-Main in the native IPS PID file');
is(services_status()->{rss_bytes}{ips}, 512 * 1024, 'RSS from legitimate Suricata process');
my @running_metrics = IPFire::API::Services::_addon_status_metrics('front is running with Process ID(s) 101 102 101.', $proc);
is_deeply(\@running_metrics, [JSON::PP::true, 200 * 1024], 'addon RSS uses reported process IDs and deduplicates them');
my @stopped_metrics = IPFire::API::Services::_addon_status_metrics('front is not running.', $proc);
is_deeply(\@stopped_metrics, [JSON::PP::false, 0], 'stopped addon has zero RSS');
my @missing_metrics = IPFire::API::Services::_addon_status_metrics('status unavailable', $proc);
is_deeply(\@missing_metrics, [undef, undef], 'unavailable addon status is not stopped');
my @unrecognized_metrics = IPFire::API::Services::_addon_status_metrics('front is running on port 1234', $proc);
is_deeply(\@unrecognized_metrics, [JSON::PP::true, undef], 'no RSS guessing from unrelated numbers');
my @stale_metrics = IPFire::API::Services::_addon_status_metrics('front is running with Process ID(s) 101 999.', $proc);
is_deeply(\@stale_metrics, [JSON::PP::true, undef], 'vanished PID makes RSS unavailable instead of incomplete');
is_deeply(IPFire::API::Services::_addon_boot_status('front enabled on boot'), JSON::PP::true, 'enabled on boot is true');
is_deeply(IPFire::API::Services::_addon_boot_status('front disabled on boot'), JSON::PP::false, 'disabled on boot is false');
is(IPFire::API::Services::_addon_boot_status('No valid runlevel symlink'), undef, 'unknown boot state is unavailable');
is(IPFire::API::Services::_addon_boot_status('enabled on boot; disabled on boot'), undef, 'conflicting boot state is unavailable');
done_testing();
