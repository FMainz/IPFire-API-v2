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
use Test::More;

use IPFire::API::AdminPage;
use IPFire::API::AdminService;
use IPFire::API::Client;

sub parse_form {
    my ($body) = @_;
    local $ENV{CONTENT_TYPE} = 'application/x-www-form-urlencoded';
    local $ENV{CONTENT_LENGTH} = length($body);
    local *STDIN;
    open STDIN, '<', \$body or die "Cannot open test form: $!";
    return IPFire::API::AdminPage::_read_form();
}

is_deeply parse_form('action=save&zone_green=1&zone_orange=1'),
    { action => 'save', zone_green => '1', zone_orange => '1' }, 'selected zones are accepted';
is_deeply parse_form('action=save&zone_green=1'),
    { action => 'save', zone_green => '1' }, 'an unchecked zone can be omitted';
is scalar parse_form('action=save&zone_green=1&zone_orange=0'),
    undef, 'an unexpected checkbox value rejects the entire form';
is scalar parse_form('action=save&zone_green=1&zone_green=1'),
    undef, 'a duplicate checkbox rejects the entire form';

is_deeply parse_form('action=save_autostart&autostart=1'),
    { action => 'save_autostart', autostart => '1' }, 'autostart may be selected';
is_deeply parse_form('action=save_autostart'),
    { action => 'save_autostart' }, 'autostart may be unchecked';
is scalar parse_form('action=save_autostart&autostart=0'),
    undef, 'an invalid autostart value rejects the submission';

is scalar parse_form('action=set_permissions&permission_updates.install=1'),
    undef, 'the form rejects permissions outside the supported catalog';
is scalar parse_form('action=set_permissions&permission_status.read=0'),
    undef, 'an invalid permission checkbox value rejects the submission';

subtest 'client permissions and token replacement through the admin service' => sub {
    my $tmp = tempdir(CLEANUP => 1);
    my $service = IPFire::API::AdminService->new({
        client_dir => "$tmp/clients",
        network_settings_file => "$tmp/networks",
        ethernet_settings_file => "$tmp/ethernet",
    }, $>);
    my $auth = $service->{clients};
    my $created = $service->_dispatch({ action => 'add', name => 'default' });
    my $identity = $auth->authenticate("Bearer $created->{token}");
    my $monitoring = { 'status.read' => 1, 'monitoring.read' => 1 };
    my $status = { 'status.read' => 1 };
    is_deeply $auth->permissions_for($identity), $monitoring, 'creation defaults to read permissions';
    $service->_dispatch({ action => 'revoke', name => 'default' });

    for my $role (qw(monitoring status)) {
        my $token = "$role." . 'a' x 64;
        my $path = "$tmp/clients/$role.client";
        open my $record, '>', $path or die "Cannot write legacy client: $!";
        chmod 0600, $path or die "Cannot protect legacy client: $!";
        print {$record} "$role ", sha256_hex($token), "\n";
        close $record or die "Cannot close legacy client: $!";
        my $legacy = $auth->authenticate("Bearer $token");
        is_deeply $auth->permissions_for($legacy), $role eq 'monitoring' ? $monitoring : $status,
            "legacy $role access is preserved";
    }

    my $authorization = 'Bearer monitoring.' . 'a' x 64;
    $identity = $auth->authenticate($authorization);
    for my $invalid (['updates.install'], ['status.read', 'status.read'], undef) {
        eval { $service->_dispatch({ action => 'set_permissions', name => 'monitoring', permissions => $invalid }) };
        like $@, qr/Invalid client permissions/, 'unknown, duplicate or missing permission selections are rejected';
    }
    is_deeply $auth->permissions_for($identity), $monitoring, 'invalid changes preserve existing access';
    $service->_dispatch({ action => 'set_permissions', name => 'monitoring', permissions => ['status.read'] });
    is_deeply $auth->permissions_for($identity), $status, 'permission changes preserve the token';
    my $connection = IPFire::API::Client->new(undef, $auth);
    $connection->{identity} = $identity;
    $connection->{subscriptions}{'red.traffic'} = { next_check => 1 };
    $connection->queue_event(2);
    is_deeply $connection->{subscriptions}, {}, 'an open connection drops subscriptions after permissions are reduced';
    is $connection->{output}, '', 'no disallowed event was queued';
    my $state = $service->_dispatch({ action => 'list' });
    is_deeply $state->{clients}, [qw(monitoring status)], 'client listing preserves names';
    is_deeply $state->{client_permissions}, { monitoring => ['status.read'], status => ['status.read'] },
        'client listing reports the selected permissions';

    my $rotated = $service->_dispatch({ action => 'rotate_token', name => 'monitoring' });
    ok !defined($auth->permissions_for($identity)), 'rotation invalidates the previously authenticated identity';
    ok !defined(scalar $auth->authenticate($authorization)), 'old token can no longer authenticate';
    my $replacement = $auth->authenticate("Bearer $rotated->{token}");
    is_deeply $auth->permissions_for($replacement), $status, 'replacing the token preserves permissions';
    $service->_dispatch({ action => 'set_permissions', name => 'monitoring', permissions => [] });
    is_deeply $auth->permissions_for($replacement), {}, 'saving no permissions disables access without discarding the token';
    $service->_dispatch({ action => 'revoke', name => 'monitoring' });
    ok !defined($auth->permissions_for($replacement)), 'deletion revokes the replacement token';
    eval { $service->_dispatch({ action => 'rotate_token', name => 'monitoring' }) };
    like $@, qr/Client not found/, 'rotation does not recreate a deleted client';
};

subtest 'admin service dispatches only explicit daemon commands' => sub {
    no warnings 'redefine';
    my @commands;
    my $state = "running disabled\n";
    local *IPFire::API::AdminService::_run_init = sub {
        push @commands, $_[0];
        return $_[0] eq 'daemon-state' ? $state : '';
    };
    my $service = IPFire::API::AdminService->new({}, $>);
    is_deeply IPFire::API::AdminService::_daemon_state(), { running => 1, autostart => 0 },
        'running and autostart states are independent';
    $state = "unexpected\n";
    is scalar IPFire::API::AdminService::_daemon_state(), undef, 'invalid status is unavailable';
    for my $action (qw(start_daemon stop_daemon enable_daemon_autostart disable_daemon_autostart)) {
        is_deeply $service->_dispatch({ action => $action }), { saved => 1 }, "$action succeeds";
    }
    eval { $service->_dispatch({ action => 'restart' }); };
    like $@, qr/Invalid admin action/, 'the combined restart is unavailable over the admin socket';
    is_deeply \@commands, [qw(daemon-state daemon-state daemon-start daemon-stop daemon-enable daemon-disable)],
        'only the intended init commands are invoked';
};

subtest 'status pages return to the GET view after ten seconds' => sub {
    no warnings 'once', 'redefine';
    local $INC{'/var/ipfire/general-functions.pl'} = 1;
    local $INC{'/var/ipfire/header.pl'} = 1;
    local *Header::openpage = local *Header::closepage = sub {};
    local *Header::openbox = local *Header::closebox = sub {};
    my @requests;
    local *IPFire::API::AdminPage::_request = sub {
        my ($request) = @_;
        push @requests, $request;
        return {
            clients => [qw(test empty unavailable)],
            client_permissions => { test => ['status.read'], empty => [] },
        } if $request->{action} eq 'list';
        return { token => 'one-time-token' } if $request->{action} =~ /\A(?:add|rotate_token)\z/;
        return { error => 'Start failed' } if $request->{action} eq 'start_daemon';
        return { saved => 1 };
    };

    my $csrf = 'a' x 64;
    local $ENV{REMOTE_USER} = 'admin';
    local $ENV{HTTPS} = 'on';
    local $ENV{HTTP_COOKIE} = "__Host-ipfire-api-csrf=$csrf";
    local $ENV{CONTENT_TYPE} = 'application/x-www-form-urlencoded';

    my $render = sub {
        my ($body) = @_;
        local $ENV{REQUEST_METHOD} = defined $body ? 'POST' : 'GET';
        $body //= '';
        local $ENV{CONTENT_LENGTH} = length($body);
        local *STDIN;
        local *STDOUT;
        my $output = '';
        open STDIN, '<', \$body or die "Cannot open test form: $!";
        open STDOUT, '>', \$output or die "Cannot capture test response: $!";
        do './cgi-bin/api-admin.cgi';
        die $@ if $@;
        return $output;
    };

    my $refresh = qr{^Refresh: 10; url=/cgi-bin/api-admin\.cgi\r$}m;
    like $render->("action=stop_daemon&csrf=$csrf"), $refresh, 'successful POST status refreshes to the page URL';
    like $render->("action=start_daemon&csrf=$csrf"), $refresh, 'failed POST status refreshes too';
    like $render->("action=unknown&csrf=$csrf"), $refresh, 'form validation errors also return to GET';
    my $get_page = $render->();
    unlike $get_page, qr/^Refresh:/m, 'GET has no automatic refresh';
    like $get_page, qr{method="post" action="/cgi-bin/api-admin\.cgi\?submit=1"},
        'form submits to a different URL from the timed return';
    my ($test_row) = $get_page =~ m{(<tr><td[^>]*>test</td>.*?</tr>)}s;
    like $test_row, qr{id="client-permissions-test".*?name="permission_status\.read" value="1" checked}s,
        'the row checks the stored permission';
    like $test_row, qr{name="permission_monitoring\.read" value="1">},
        'the row shows monitoring unchecked';
    like $test_row, qr{type="submit" form="client-permissions-test" title="Save permissions for test"[^>]*><img src="/images/floppy\.gif"},
        'the save icon submits only the selected client form';
    my ($empty_row) = $get_page =~ m{(<tr><td[^>]*>empty</td>.*?</tr>)}s;
    like $empty_row, qr{name="permission_status\.read" value="1">.*?name="permission_monitoring\.read" value="1">}s,
        'a client with no permissions has both checkboxes unchecked';
    like $get_page, qr{>unavailable</td><td>Permissions unavailable</td>}, 'missing permission data is distinct from an empty list';
    unlike $get_page, qr{form="client-permissions-unavailable"}, 'missing permission data cannot be saved from the row';
    like $get_page, qr{type="submit" title="Replace token for test"[^>]*><img src="/images/reload\.gif"},
        'the replace action is a labeled submit button';
    like $get_page, qr{type="submit" title="Delete client test"[^>]*><img src="/images/delete\.gif"},
        'the delete action is a labeled submit button';
    my $token_page = $render->("action=add&name=test&permission_status.read=1&csrf=$csrf");
    is_deeply $requests[-2], { action => 'add', name => 'test', permissions => ['status.read'] },
        'the WebGUI passes the selected permissions for new clients';
    unlike $token_page, qr/^Refresh:/m, 'new token remains visible';
    like $token_page, qr{href="/cgi-bin/api-admin\.cgi">Return to administration}, 'token page links directly to GET';
    $render->("action=set_permissions&name=test&permission_monitoring.read=1&csrf=$csrf");
    is_deeply $requests[-2], { action => 'set_permissions', name => 'test', permissions => ['monitoring.read'] },
        'the WebGUI passes monitoring without silently granting basic status';
    $render->("action=set_permissions&name=test&csrf=$csrf");
    is_deeply $requests[-2], { action => 'set_permissions', name => 'test', permissions => [] },
        'clearing all checkboxes submits an explicit empty permission list';
    my $replacement_page = $render->("action=rotate_token&name=test&csrf=$csrf");
    is_deeply $requests[-2], { action => 'rotate_token', name => 'test' }, 'the WebGUI requests token replacement';
    unlike $replacement_page, qr/^Refresh:/m, 'the replacement token remains visible';
    $render->("action=revoke&name=test&csrf=$csrf");
    is_deeply $requests[-2], { action => 'revoke', name => 'test' }, 'the delete button still revokes the client';

    {
        local $ENV{REMOTE_USER} = '';
        like $render->(), qr/^Status: 403 Forbidden\r$/m, 'the new endpoint requires a WebGUI login';
    }
    {
        local $ENV{HTTPS} = 'off';
        like $render->(), qr/^Status: 403 Forbidden\r$/m, 'the new endpoint requires HTTPS';
    }
};

done_testing;
