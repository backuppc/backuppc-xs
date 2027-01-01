#!/usr/bin/perl

# Errors while the pool and the reference counts are written or read must be reported.  Otherwise files are lost,
# and nobody notices it.

use strict;
use warnings;

use File::Find;
use File::Path;
use File::Temp;
use Test::More 0.96;
use BackupPC::XS qw( :all );

my $Dir = $ARGV[0] || File::Temp::tempdir("bpcxs.XXXXXX", TMPDIR => 1, CLEANUP => 1);
mkpath(["$Dir/pool", "$Dir/cpool", "$Dir/pc/h1/0/refCnt"]);
BackupPC::XS::Lib::ConfInit($Dir, 32000, 0, 0);

#
# Different sizes; the data can't be compressed much
#
srand(1);
my @Sizes = (1, 3000, 30000, 1 << 20, 9 << 20);
my @Data  = map { join("", map { pack("N", rand(1 << 32)) } 0 .. $_ / 4) } @Sizes;

sub poolWrite
{
    my($compress, $data) = @_;
    my $pool = BackupPC::XS::PoolWrite::new($compress);
    $pool->write(\$data);
    my($match, $digest, $size, $errorCnt) = $pool->close();
    return ($errorCnt, unpack("H*", $digest));
}

if ( @ARGV ) {
    #
    # we are called by the first test with a limit for the size of files
    #
    $SIG{XFSZ} = "IGNORE";
    foreach my $compress ( 0, 3 ) {
        print(join(" ", (poolWrite($compress, $_))[0]), "\n") foreach ( @Data );
    }
    exit(0);
}

sub poolFiles
{
    my @files;
    find({no_chdir => 1, wanted => sub { push(@files, $_) if ( -f $_ && !m{/LOCK$} ) }}, "$Dir/pool", "$Dir/cpool");
    return @files;
}

subtest(
    "pool files that can't be written" => sub {
        my $inc = join(" ", map {"'-I$_'"} grep { !ref($_) } @INC);
        my @out = split(/\n/, `sh -c "ulimit -f 1; exec $^X $inc $0 $Dir"`);
        my @big = map { $_ > 1024 ? 1 : 0 } @Sizes, @Sizes;
        is(join(" ", map { $_ ? 1 : 0 } @out), "@big", "the errors are reported");
        is(scalar(poolFiles()),                2,      "there are no damaged files in the pool");
        foreach my $compress ( 0, 3 ) {
            foreach my $data ( @Data ) {
                my($errorCnt, $digest) = poolWrite($compress, $data);
                my($file) = glob($Dir . ($compress ? "/cpool" : "/pool") . "/*/*/$digest");
                is($errorCnt, 0, "it works without the limit");
                is(BackupPC::XS::FileDigest::digest($file, $compress), pack("H*", $digest), "contents");
            }
        }
    }
);

subtest(
    "old pool file that is used again" => sub {
        my($errorCnt, $digest) = poolWrite(3, $Data[1]);
        my($file) = glob("$Dir/cpool/*/*/$digest");
        my $old = time - 10 * 24 * 3600;
        utime($old, $old, $file);
        poolWrite(3, $Data[1]);
        cmp_ok((stat($file))[9], ">", $old + 9 * 24 * 3600, "it gets a new time, since BackupPC removes old files");
    }
);

subtest(
    "reference count file that is too short" => sub {
        my $file   = "$Dir/count";
        my $counts = BackupPC::XS::PoolRefCnt::new();
        $counts->set(pack("N4", $_, 1, 2, 3), $_) foreach ( 1 .. 2000 );
        is($counts->write($file), 0, "write");
        my $size = -s $file;
        my $read = BackupPC::XS::PoolRefCnt::new();
        is($read->read($file), 0, "read");
        is($read->get(pack("N4", 2000, 1, 2, 3)), 2000, "count");
        my @wrong;
        foreach my $length ( 0 .. 40, map({ $_ * 501 } 1 .. $size / 501), $size - 40 .. $size - 1 ) {
            open(my $in, "<:raw", $file);
            sysread($in, my $text, $length);
            close($in);
            open(my $out, ">:raw", "$file.short");
            print($out $text);
            close($out);
            push(@wrong, $length) if ( !BackupPC::XS::PoolRefCnt::new()->read("$file.short") );
        }
        is("@wrong", "", "each shorter file gives an error");
    }
);

subtest(
    "directory that can't be read" => sub {
        plan(skip_all => "root can read each directory") if ( $> == 0 );
        my $delta = BackupPC::XS::DeltaRefCnt::new("$Dir/pc/h1/0");
        mkpath("$Dir/pc/h1/0/fshare/fdir");
        is(BackupPC::XS::DirOps::refCountAll("$Dir/pc/h1/0", 3, 1, $delta), 0, "no error");
        chmod(0, "$Dir/pc/h1/0/fshare/fdir");
        is(BackupPC::XS::DirOps::refCountAll("$Dir/pc/h1/0", 3, 1, $delta), 1, "error");
        chmod(0700, "$Dir/pc/h1/0/fshare/fdir");
    }
);

subtest(
    "directories whose names are too long" => sub {
        my $ac = BackupPC::XS::AttribCache::new("h1", 5, "share", 3);
        my %file = (type => 0, mode => 0644, uid => 1, gid => 1, size => 0, mtime => 1, inode => 1, nlinks => 0, digest => "");
        $ac->set("dir/file", {%file});
        $ac->set("x" x 255 . "/file", {%file});
        $ac->set(join("/", ("y" x 100) x 45) . "/file", {%file});
        my $ret = $ac->flush(1);
        ok(!$ret, "no error");
        is(scalar(() = glob("$Dir/pc/h1/5/fshare/fdir/attrib*")), 1, "the other files are stored");
        my $messages = join("", @{BackupPC::XS::Lib::logMsgGet() || []});
        is(scalar(() = $messages =~ /is too long/g), 2, "messages");
    }
);

done_testing();
