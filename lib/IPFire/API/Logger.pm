#
#############################################################################
#                                                                           #
# IPFire API v2 - An API for the IPFire firewall                            #
# Copyright (C) 2026 Frank Mainz                                            #
#                                                                           #
# SPDX-License-Identifier: GPL-3.0-only                                     #
#                                                                           #
# This program is free software: you can redistribute it and/or modify      #
# it under the terms of the GNU General Public License, version 3,          #
# as published by the Free Software Foundation.                             #
#                                                                           #
# This program is distributed in the hope that it will be useful,           #
# but WITHOUT ANY WARRANTY; without even the implied warranty of            #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the             #
# GNU General Public License for more details.                              #
#                                                                           #
# You should have received a copy of the GNU General Public License         #
# along with this program. If not, see <https://www.gnu.org/licenses/>.     #
#                                                                           #
#############################################################################
#
# Author: Frank Mainz
#
# Central logging module for IPFire API v2.
# Provides configurable log levels, file logging and log rotation support.
#

package IPFire::API::Logger;

use strict;
use warnings;

use IO::Handle;
use Fcntl qw(O_WRONLY O_APPEND O_CREAT O_NOFOLLOW O_NONBLOCK);
use POSIX qw(strftime);

my %LEVELS = (
    TRACE => 0,
    DEBUG => 1,
    INFO  => 2,
    WARN  => 3,
    ERROR => 4,
);

sub new {
    my ($class, %args) = @_;

    my $level = uc($args{level} // 'INFO');

    die "Invalid log level: $level\n"
        unless exists $LEVELS{$level};

    my $self = bless {
        file  => $args{file},
        level => $level,
        fh    => undef,
    }, $class;

    if (defined $self->{file}) {
        $self->reopen()
            or die "Cannot open API log file: $self->{file}\n";
    }

    return $self;
}

sub reopen {
    my ($self) = @_;

    return 1 unless defined $self->{file};

    my $fh;

    unless (sysopen(
        $fh,
        $self->{file},
        O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_NONBLOCK,
        0640
    )) {
        warn "Cannot open API log file: $!\n";
        return 0;
    }

    unless (-f $fh) {
        close $fh;
        warn "API log target is not a regular file\n";
        return 0;
    }

    $fh->autoflush(1);

    my $old_fh = $self->{fh};
    $self->{fh} = $fh;

    close $old_fh if defined $old_fh;

    return 1;
}

sub log {
    my ($self, $level, $message) = @_;

    $level = uc($level);

    return 0 unless exists $LEVELS{$level};
    return 1 if $LEVELS{$level} < $LEVELS{$self->{level}};

    $message //= '';

    # Prevent multiline log injection.
    $message =~ s/[\x00-\x1f\x7f]/ /g;

    my $timestamp = strftime(
        '%Y-%m-%d %H:%M:%S %z',
        localtime()
    );

    my $line = sprintf(
        "%s [%s] [PID %d] %s\n",
        $timestamp,
        $level,
        $$,
        $message
    );

    my $fh = $self->{fh} // \*STDERR;

    unless (print {$fh} $line) {
        warn "Cannot write API log entry: $!\n";
        return 0;
    }

    return 1;
}

sub trace { shift->log('TRACE', @_); }
sub debug { shift->log('DEBUG', @_); }
sub info  { shift->log('INFO',  @_); }
sub warn  { shift->log('WARN',  @_); }
sub error { shift->log('ERROR', @_); }

sub close {
    my ($self) = @_;

    if (defined $self->{fh}) {
        close $self->{fh};
        $self->{fh} = undef;
    }
}

sub DESTROY {
    my ($self) = @_;
    $self->close();
}

1;
