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
use POSIX qw(mkfifo);
use Symbol qw(gensym);
use Test::More;

use IPFire::API::Auth;
use IPFire::API::Client;
use IPFire::API::Logger;
use IPFire::API::RequestLimit;

{
    package Local::LogTestSocket;

    sub accept_SSL { return 1; }

    sub sysread {
        my $socket = $_[0];
        $_[1] = delete ${*$socket}{input} // '';
        return length $_[1];
    }

    sub syswrite {
        my ($socket, undef, $length) = @_;
        return delete(${*$socket}{first_write_size}) // $length;
    }
}

sub read_log {
    my ($path) = @_;
    open my $file, '<', $path or die "Cannot read $path: $!";
    return do { local $/; <$file> } // '';
}

my $dir = tempdir(CLEANUP => 1);
my $path = "$dir/daemon.log";
my $logger = IPFire::API::Logger->new(file => $path, level => 'warn');
$logger->info('filtered message');
$logger->warn("first\nsecond\r\x00end");
my $initial = read_log($path);
is($initial =~ tr/\n/\n/, 1, 'filtering and sanitization produce one line');
like($initial, qr/\[WARN\] \[PID $$\] first second  end\n\z/, 'log line contains level, PID and sanitized message');

rename $path, "$path.1" or die "Cannot rotate log: $!";
defined mkfifo($path, 0600) or die "Cannot create FIFO: $!";
{
    local $SIG{__WARN__} = sub {};
    local $SIG{ALRM} = sub { die "Reopen blocked on FIFO\n" };
    alarm 2;
    ok(!$logger->reopen(), 'an unusable FIFO does not block reopen');
    alarm 0;
}
$logger->error('still logging to the archive');
like(read_log("$path.1"), qr/still logging to the archive/, 'a failed reopen retains the old handle');

unlink $path or die "Cannot remove FIFO: $!";
ok($logger->reopen(), 'reopen creates a new file when necessary');
$logger->warn('new log entry');
like(read_log($path), qr/new log entry/, 'new entries are written to the new log');
unlike(read_log("$path.1"), qr/new log entry/, 'the archive receives no more entries');

my $stderr = '';
{
    open my $capture, '>', \$stderr or die "Cannot capture log output: $!";
    local *STDERR = $capture;
    my $default = IPFire::API::Logger->new();
    $default->info('standard error fallback');
    ok($default->reopen(), 'reopen succeeds with no log file configured');
}
like($stderr, qr/\[INFO\] \[PID $$\] standard error fallback\n\z/, 'default logger writes to stderr');
eval { IPFire::API::Logger->new(level => 'unknown') };
like($@, qr/Invalid log level/, 'invalid log levels are rejected');

my $connections_path = "$dir/connections.log";
my $connection_logger = IPFire::API::Logger->new(file => $connections_path);
my $auth = IPFire::API::Auth->new("$dir/clients");
my $token = $auth->add_client('test-client');
my $limit = IPFire::API::RequestLimit->new();
my $upgrade = join "\r\n", 'GET / HTTP/1.1', 'Host: localhost',
    'Connection: Upgrade', 'Upgrade: websocket', 'Sec-WebSocket-Version: 13',
    'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==', '';

my $socket = bless gensym(), 'Local::LogTestSocket';
${*$socket}{input} = $upgrade . "Authorization: Bearer $token\r\n\r\n";
${*$socket}{first_write_size} = 5;
my $connection = IPFire::API::Client->new($socket, $auth, $limit, $connection_logger, '127.0.0.1:12345');
$connection->advance(); # TLS handshake
$connection->advance(); # Read upgrade request
$connection->advance(); # Send part of the HTTP upgrade response
is(read_log($connections_path), '', 'a partial upgrade response does not log a connection');
$connection->advance();
like(read_log($connections_path), qr/\[INFO\].*WebSocket client connected: client=test-client peer=127\.0\.0\.1:12345/,
    'the complete upgrade response logs the authenticated client and peer');
$connection->close();
$connection->close();
my @disconnects = read_log($connections_path) =~ /WebSocket client disconnected:.*reason=connection ended/g;
is(scalar @disconnects, 1, 'a successful connection is logged as disconnected only once');

my $denied_socket = bless gensym(), 'Local::LogTestSocket';
my $invalid = 'test-client.' . ('0' x 64);
${*$denied_socket}{input} = $upgrade . "Authorization: Bearer $invalid\r\n\r\n";
my $denied = IPFire::API::Client->new($denied_socket, $auth, $limit, $connection_logger, '127.0.0.1:12346');
$denied->advance();
$denied->advance();
$denied->advance();
$denied->close();
my $connection_log = read_log($connections_path);
like($connection_log, qr/\[WARN\].*WebSocket upgrade rejected: peer=127\.0\.0\.1:12346 status=401 reason=authentication failed/,
    'a failed authentication logs the peer and reason');
unlike($connection_log, qr/WebSocket client (?:connected|disconnected):[^\n]*127\.0\.0\.1:12346/,
    'a failed upgrade does not generate WebSocket lifecycle messages');
ok(!(grep { index($connection_log, $_) >= 0 } $token, $invalid, sha256_hex($token)),
    'connection logs omit credentials and the token digest');

done_testing();
