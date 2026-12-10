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
#   A path is split at its last unescaped colon, as safe splits it, and
#   what follows names a single key.
#   `set PATH key@- [key=value ...]` adds keys to a secret, reading a key@-
#   value from stdin as safe does, and a later get reads them back.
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
my (\$cmd) = grep { \$_ eq 'exists' || \$_ eq 'get' || \$_ eq 'set' } \@ARGV;
\$cmd //= '';
my \$path = \$ARGV[-1] // '';
# safe splits a path at its last unescaped colon, and reads what follows
# as a key.
my ( \$at, \$i ) = ( -1, 0 );
while ( \$i < length \$path ) {
	my \$c = substr( \$path, \$i, 1 );
	if ( \$c eq '\\\\' ) { \$i += 2; next }
	\$at = \$i if \$c eq ':';
	\$i++;
}
my \$key;
if ( \$cmd ne 'set' && \$at >= 0 ) {
	\$key  = substr( \$path, \$at + 1 );
	\$path = substr( \$path, 0, \$at );
}
\$path =~ s{\\\\(.)}{\$1}g;
\$path =~ s{\\A/+}{};
open( my \$fh, '<', "\$dir/paths.json" ) or exit 3;
my \$paths = JSON::PP::decode_json( do { local \$/; <\$fh> } );
my \$what  = \$paths->{\$path};
sub refuse { print STDERR "!! Code: 403. Errors:\\n\\n* 1 error occurred:\\n\\t* permission denied\\n\\n"; exit 1 }
sub fail   { print STDERR "!! Get \\"https://10.99.0.10:8200/v1/\$path\\": dial tcp 10.99.0.10:8200: connect: connection refused\\n"; exit 1 }
if ( \$cmd eq 'set' ) {
	my (\$at) = grep { \$ARGV[\$_] eq 'set' } 0 .. \$#ARGV;
	my ( \$where, \@pairs ) = \@ARGV[ \$at + 1 .. \$#ARGV ];
	\$where =~ s{\\A/+}{};
	my \$there = \$paths->{\$where};
	refuse() if defined(\$there) && !ref(\$there) && \$there eq 'denied';
	fail()   if defined(\$there) && !ref(\$there) && \$there eq 'failed';
	\$there = { data => {} } unless ref(\$there) eq 'HASH';
	for my \$pair (\@pairs) {
		if ( \$pair =~ /\\A([^=\@]+)\@-\\z/ ) {
			\$there->{data}{\$1} = do { local \$/; scalar <STDIN> } // '';
		} elsif ( \$pair =~ /\\A([^=]+)=(.*)\\z/s ) {
			\$there->{data}{\$1} = \$2;
		} else {
			print STDERR "!! unrecognized argument \$pair\\n";
			exit 1;
		}
	}
	\$paths->{\$where} = \$there;
	open( my \$out, '>', "\$dir/paths.json" ) or exit 3;
	print \$out JSON::PP->new->canonical->encode(\$paths);
	close \$out;
	exit 0;
}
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
	if ( defined \$key ) {
		my \$value = ( \$what->{data} // {} )->{\$key};
		exit( defined(\$value) ? 0 : 1 ) if \$cmd eq 'exists';
		unless ( defined \$value ) { print STDERR "!! no key \$key at \$path\\n"; exit 1 }
		print "\$value\\n";
		exit 0;
	}
	exit 0 if \$cmd eq 'exists';
	print "--- # \$path\\n";
	my \$data = \$what->{data} // {};
	print "{}\\n" unless %\$data;    # safe prints an empty secret as an empty map
	print "\$_: \\"\$data->{\$_}\\"\\n" for sort keys %\$data;
	exit 0;
}
exit 3;
EOF
}

1;
