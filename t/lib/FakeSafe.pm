package FakeSafe;

# A stand-in `safe` on PATH, so a test can drive the real Service::Vault
# and Genesis::Env of whichever Genesis library it runs against. Genesis
# builds differ in how they read the vault: 3.2.0 reads with `safe get` and
# `safe exists` and takes any failure as nothing stored, while later builds
# read strictly. A test that replaces those methods never reaches the code
# that differs, so these tests leave them alone and answer at the safe
# command instead.
#
#   FakeSafe::start(%paths) writes the script and puts it first on PATH.
#   Each path maps to what safe finds there:
#     { data => { key => value } }   a secret
#     'denied'                       the vault refuses the read (403)
#     'failed'                       the vault does not answer
#     'gone'                         exists finds it, and then get fails
#   and any other path holds nothing. Leading slashes do not matter.
#
#   FakeSafe::vault($url) is a real Service::Vault for that target.
#   FakeSafe::calls() is each command safe was run with, as text.
#
# safe's own behavior is copied here: `exists` exits 0 when a secret is
# there and 1 with no output when nothing is, `get` prints the secret as
# YAML or says "no secret exists at path", and every other failure exits
# 1 after a line that starts with "!!".

use v5.20;
use warnings;
use File::Temp qw(tempdir);
use JSON::PP;

my ( $dir, $saved_path );

sub start {
	my (%paths) = @_;
	$dir //= tempdir( CLEANUP => 1 );
	my %norm = map { ( s{\A/+}{}r => $paths{$_} ) } keys %paths;
	_write( "$dir/paths.json", JSON::PP->new->canonical->encode( \%norm ) );
	_write( "$dir/calls", '' );
	_write( "$dir/safe", _script() );
	chmod 0755, "$dir/safe";
	$saved_path //= $ENV{PATH};
	$ENV{PATH}          = "$dir:$saved_path";
	$ENV{FAKE_SAFE_DIR} = $dir;
	return $dir;
}

sub stop {
	$ENV{PATH} = $saved_path if defined $saved_path;
	delete $ENV{FAKE_SAFE_DIR};
}

sub vault {
	my ( $url, $name ) = @_;
	require Service::Vault;
	return bless { url => $url, name => $name // 'fake-vault' }, 'Service::Vault';
}

sub calls {
	open( my $fh, '<', "$dir/calls" ) or return ();
	chomp( my @lines = <$fh> );
	return @lines;
}

sub _write {
	my ( $path, $content ) = @_;
	open( my $fh, '>', $path ) or die "cannot write $path: $!";
	print $fh $content;
	close $fh;
}

sub _script {
	return <<"EOF";
#!$^X
use strict;
use warnings;
use JSON::PP;
my \$dir = \$ENV{FAKE_SAFE_DIR} or exit 3;
open( my \$log, '>>', "\$dir/calls" ) or exit 3;
print \$log join( ' ', \@ARGV ), "\\n";
close \$log;
my (\$cmd) = grep { \$_ eq 'exists' || \$_ eq 'get' } \@ARGV;
\$cmd //= '';
my \$path = \$ARGV[-1] // '';
\$path =~ s{\\\\(.)}{\$1}g;
\$path =~ s{\\A/+}{};
open( my \$fh, '<', "\$dir/paths.json" ) or exit 3;
my \$paths = JSON::PP::decode_json( do { local \$/; <\$fh> } );
my \$what  = \$paths->{\$path};
sub refuse { print STDERR "!! Code: 403. Errors:\\n\\n* 1 error occurred:\\n\\t* permission denied\\n\\n"; exit 1 }
sub fail   { print STDERR "!! Get \\"https://10.99.0.10:8200/v1/\$path\\": dial tcp 10.99.0.10:8200: connect: connection refused\\n"; exit 1 }
if ( \$cmd eq 'exists' || \$cmd eq 'get' ) {
	refuse() if defined(\$what) && !ref(\$what) && \$what eq 'denied';
	fail()   if defined(\$what) && !ref(\$what) && \$what eq 'failed';
	if ( defined(\$what) && !ref(\$what) && \$what eq 'gone' ) {
		exit 0 if \$cmd eq 'exists';
		fail();
	}
	unless ( ref(\$what) eq 'HASH' ) {
		exit 1 if \$cmd eq 'exists';
		print STDERR "!! no secret exists at path `\$path`\\n";
		exit 1;
	}
	exit 0 if \$cmd eq 'exists';
	print "--- # \$path\\n";
	my \$data = \$what->{data} // {};
	print "\$_: \\"\$data->{\$_}\\"\\n" for sort keys %\$data;
	exit 0;
}
exit 3;
EOF
}

1;
