package IPFire::API::Backups;

use strict;
use warnings;

use Errno qw(ENOENT);
use Exporter 'import';
use Fcntl qw(S_ISDIR S_ISREG);

our @EXPORT_OK = qw(backups_list);

sub _entries {
    my ($directory, $pattern) = @_;
    my @status = lstat $directory;
    return $! == ENOENT ? [] : undef unless @status;
    return undef unless S_ISDIR($status[2]) && opendir(my $dir, $directory);
    my @files;
    for my $name (sort { $b cmp $a } readdir $dir) {
        next unless $name =~ $pattern;
        my @stat = lstat "$directory/$name";
        next unless @stat && S_ISREG($stat[2]);
        push @files, { filename => $name, size_bytes => $stat[7], modified_at => $stat[9] };
    }
    return \@files;
}

sub backups_list {
    my $directory = $ENV{IPFIRE_API_BACKUP_DIRECTORY} // '/var/ipfire/backup';
    my $iso_directory = $ENV{IPFIRE_API_BACKUP_ISO_DIRECTORY} // '/var/tmp/backupiso';
    my $ipf = qr/\A[A-Za-z0-9][A-Za-z0-9._:-]*\.ipf\z/;
    my $system = -d $directory ? _entries($directory, $ipf) : undef;
    my $addons = defined($system) ? _entries("$directory/addons/backup", $ipf) : undef;
    if (defined $addons) {
        $_->{addon} = $_->{filename} =~ s/\.ipf\z//r for @$addons;
    }
    my $includes = defined($system)
        ? _entries("$directory/addons/includes", qr/\A[A-Za-z0-9][A-Za-z0-9_-]*\z/) : undef;
    return {
        system => $system, addons => $addons,
        addons_available => defined($includes) ? [sort map { $_->{filename} } @$includes] : undef,
        isos => _entries($iso_directory, qr/\A[A-Za-z0-9][A-Za-z0-9._:-]*-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{2}:?[0-9]{2}\.iso\z/),
    };
}

1;
