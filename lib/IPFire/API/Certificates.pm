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

package IPFire::API::Certificates;

use strict;
use warnings;

use Exporter 'import';
use IO::Socket::SSL qw(SSL_VERIFY_NONE);
use Net::SSLeay ();
use POSIX qw(strftime);
use Time::Local qw(timegm_modern);

our @EXPORT_OK = qw(certificate_status);

sub certificate_status {
    return { apache => _apache(), openvpn => { clients => _openvpn_clients() } };
}

sub _apache {
    my $unavailable = { status => 'unavailable', map { $_ => undef }
        qw(subject issuer not_before not_after remaining remaining_days) };
    # Inspect the certificate actually in use, including ACME deployments.
    my $socket = IO::Socket::SSL->new(
        PeerAddr => '127.0.0.1',
        PeerPort => $ENV{IPFIRE_API_WEBGUI_PORT} // 444,
        Timeout => 1,
        SSL_hostname => '',
        SSL_verify_mode => SSL_VERIFY_NONE,
    ) or return $unavailable;
    my $cert = $socket->peer_certificate() or return $unavailable;
    my $starts = Net::SSLeay::ASN1_TIME_timet(Net::SSLeay::X509_get_notBefore($cert));
    my $expires = Net::SSLeay::ASN1_TIME_timet(Net::SSLeay::X509_get_notAfter($cert));
    return $unavailable unless defined($starts) && defined($expires);
    my $now = time();
    return {
        status => $expires <= $now ? 'expired' : $starts > $now ? 'not_yet_valid' : 'valid',
        subject => $socket->peer_certificate('subject'),
        issuer => $socket->peer_certificate('issuer'),
        not_before => _timestamp($starts), not_after => _timestamp($expires),
        _remaining($now, $expires),
    };
}

sub _serial_key {
    my ($serial) = @_;
    $serial = uc $serial;
    $serial =~ s/\A0+(?=[0-9A-F])//;
    return $serial;
}

sub _openvpn_clients {
    my $dir = $ENV{IPFIRE_API_OPENVPN_CERT_DIR} // '/var/ipfire/ovpn/certs';
    return undef unless open my $index, '<', "$dir/index.txt";
    my $bio = Net::SSLeay::BIO_new_file("$dir/servercert.pem", 'r') or return undef;
    my $cert = Net::SSLeay::PEM_read_bio_X509($bio);
    Net::SSLeay::BIO_free($bio);
    return undef unless $cert;
    my $serial = Net::SSLeay::P_ASN1_INTEGER_get_hex(Net::SSLeay::X509_get_serialNumber($cert));
    Net::SSLeay::X509_free($cert);
    return undef unless defined $serial && $serial =~ /\A[0-9A-Fa-f]+\z/;
    my $server_serial = _serial_key($serial);
    my $now = time();
    my @clients;
    while (my $line = <$index>) {
        $line =~ s/\r?\n\z//;
        my ($flag, $expiry, undef, $serial, undef, $subject) = split /\t/, $line, 6;
        next unless defined($subject) && $serial =~ /\A[0-9A-Fa-f]+\z/ && _serial_key($serial) ne $server_serial;
        my ($name) = $subject =~ m{(?:\A|/)CN=((?:\\.|[^/\\])+)};
        next unless defined $name;
        $name =~ s{\\/}{/}g;
        my $expires = _index_expiry($expiry);
        next unless defined $expires;
        push @clients, {
            common_name => $name, serial => $serial,
            status => $flag eq 'R' ? 'revoked' : $flag eq 'E' || $expires <= $now ? 'expired'
                : $flag eq 'V' ? 'valid' : 'unknown',
            not_after => _timestamp($expires), _remaining($now, $expires),
        };
    }
    return \@clients;
}

sub _index_expiry {
    my ($value) = @_;
    my ($year, $month, $day, $hour, $minute, $second) =
        $value =~ /\A([0-9]{2}|[0-9]{4})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})([0-9]{2})Z\z/;
    return undef unless defined $year;
    $year += $year < 50 ? 2000 : 1900 if length($year) == 2;
    return eval { timegm_modern($second, $minute, $hour, $day, $month - 1, $year) };
}

sub _timestamp { return strftime('%Y-%m-%dT%H:%M:%SZ', gmtime($_[0])); }

sub _calendar_anchor {
    my ($now, $months) = @_;
    my ($second, $minute, $hour, $day, $month, $year) = gmtime($now);
    my $offset = $month + $months;
    $year += 1900 + int($offset / 12);
    $month = $offset % 12;
    my $end = timegm_modern(0, 0, 0, 1, ($month + 1) % 12, $year + ($month == 11)) - 86400;
    my $max_day = (gmtime($end))[3];
    return timegm_modern($second, $minute, $hour, $day > $max_day ? $max_day : $day, $month, $year);
}

sub _remaining {
    my ($now, $expires) = @_;
    return (remaining => { years => 0, months => 0, days => 0 }, remaining_days => 0) if $expires <= $now;
    my ($month, $year) = (gmtime($now))[4, 5];
    my ($end_month, $end_year) = (gmtime($expires))[4, 5];
    my $months = ($end_year - $year) * 12 + $end_month - $month;
    $months-- if _calendar_anchor($now, $months) > $expires;
    return (
        remaining => { years => int($months / 12), months => $months % 12,
            days => int(($expires - _calendar_anchor($now, $months)) / 86400) },
        remaining_days => int(($expires - $now) / 86400),
    );
}

1;
