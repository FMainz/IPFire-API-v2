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

package IPFire::API::NetworkConfig;

use strict;
use warnings;

use Errno qw(ENOENT);
use Exporter 'import';
use JSON::PP ();
use Socket qw(AF_INET AF_INET6 inet_pton);

our @EXPORT_OK = qw(network_dns network_hosts);

sub _bool { return $_[0] ? JSON::PP::true : JSON::PP::false; }

sub network_hosts {
    my $path = $ENV{IPFIRE_API_HOSTS_FILE} // '/var/ipfire/main/hosts';
    return { hosts => undef } unless open my $file, '<:encoding(UTF-8)', $path;
    my @hosts;
    while (my $line = <$file>) {
        $line =~ s/\r?\n\z//;
        next if $line =~ /\A\s*(?:#|\z)/;
        my ($enabled, $address, $hostname, $domain, $ptr) = split /,/, $line, -1;
        next unless defined($ptr) && length($address) && length($hostname);
        my %host = (
            enabled => _bool($enabled eq 'on'),
            ip_address => $address,
            hostname => $hostname,
            fqdn => length($domain) ? "$hostname.$domain" : $hostname,
            ptr_enabled => _bool($ptr ne 'off'),
        );
        $host{domain} = $domain if length($domain);
        push @hosts, \%host;
    }
    return { hosts => \@hosts };
}

sub _dns_settings {
    my ($directory) = @_;
    my %settings = (USE_ISP_NAMESERVERS => 'off', PROTO => 'UDP',
        ENABLE_SAFE_SEARCH => 'off', ENABLE_SAFE_SEARCH_YOUTUBE => 'on');
    if (open my $file, '<:encoding(UTF-8)', "$directory/settings") {
        while (my $line = <$file>) {
            my ($key, $value) = $line =~ /\A\s*([A-Z_]+)\s*=\s*(.*?)\s*\z/;
            next unless defined $key && exists $settings{$key};
            $settings{$key} = $value =~ s/\A'(.*)'\z/$1/r;
        }
    } elsif ($! != ENOENT || !-d $directory) {
        return undef;
    }

    return {
        use_isp_nameservers => _bool($settings{USE_ISP_NAMESERVERS} eq 'on'),
        protocol => $settings{PROTO},
        enable_safe_search => _bool($settings{ENABLE_SAFE_SEARCH} eq 'on'),
        enable_safe_search_youtube => _bool($settings{ENABLE_SAFE_SEARCH_YOUTUBE} eq 'on'),
    };
}

sub _manual_servers {
    my ($directory) = @_;
    unless (open my $file, '<:encoding(UTF-8)', "$directory/servers") {
        return $! == ENOENT && -d $directory ? [] : undef;
    } else {
        my %servers;
        while (my $line = <$file>) {
            $line =~ s/\r?\n\z//;
            my ($id, $address, $tls_hostname, $status, $remark) = split /,/, $line, 5;
            next unless defined($id) && $id =~ /\A[0-9]+\z/ && defined($status) && length($address);
            my %entry = (id => 0 + $id, address => $address, source => 'manual', enabled => _bool($status eq 'enabled'));
            $entry{tls_hostname} = $tls_hostname if length($tls_hostname);
            if (defined($remark) && length($remark)) {
                my %entities = (quot => '"', '#39' => "'", gt => '>', lt => '<', amp => '&');
                $remark =~ s/&(quot|#39|gt|lt|amp);/$entities{$1}/ge;
                $entry{remark} = $remark;
            }
            $servers{0 + $id} = \%entry;
        }
        return [map { $servers{$_} } sort { $a <=> $b } keys %servers];
    }
}

sub network_dns {
    my $directory = $ENV{IPFIRE_API_DNS_DIRECTORY} // '/var/ipfire/dns';
    my $run = $ENV{IPFIRE_API_PID_DIRECTORY} // '/var/run';
    my $settings = _dns_settings($directory);
    my $servers = _manual_servers($directory);
    if (defined $servers) {
        for my $index (1 .. 2) {
            next unless open my $file, '<', "$run/dns$index";
            my $address = <$file>;
            next unless defined $address;
            $address =~ s/\s+\z//;
            next unless defined(inet_pton(AF_INET, $address)) || defined(inet_pton(AF_INET6, $address));
            push @$servers, { id => "isp$index", address => $address, source => 'isp',
                enabled => $settings ? $settings->{use_isp_nameservers} : undef };
        }
    }
    return {
        settings => $settings,
        configured_servers => $servers,
        enabled_servers => defined($servers) && defined($settings) ? [grep { $_->{enabled} } @$servers] : undef,
    };
}

1;
