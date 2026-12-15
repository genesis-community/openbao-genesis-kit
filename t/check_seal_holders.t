#!/usr/bin/env perl
# Coverage for the check hook's rules on params.seal_holders and
# params.seal_threshold.
#
# Holder mode encrypts each unseal share to a named holder's PGP key at
# init.  The check hook refuses an environment whose holder list could hand
# a share to the wrong key or leave the cluster without a quorum, before
# anything is deployed or initialized.
#
# Requires the real genesis Perl library on GENESIS_LIB or ~/.genesis/lib,
# same as the hooks themselves expect.

use v5.20;
use warnings;
use FindBin;
use Test::More;

require "$FindBin::Bin/../hooks/check.pm";

my $errors_for = \&Genesis::Hook::_seal_custody::Openbao::seal_holder_errors;

# Throwaway values: the fingerprints are made up, and the keys are base64
# of plain words, since the kit passes the key through without parsing it.
sub holder {
	my ($n, %over) = @_;
	return {
		name           => "holder-$n",
		fingerprint    => sprintf('%040X', $n),
		pgp_public_key => 'dGhyb3dhd2F5LWtleS0' . $n . 'Cg==',
		%over,
	};
}

sub holders { [ map { holder($_) } 1 .. $_[0] ] }

sub has_error {
	my ($errors, $re, $label) = @_;
	ok( ( grep { $_ =~ $re } @$errors ), $label ) or diag( explain $errors );
}

# --- default mode --------------------------------------------------------------

subtest 'no holder params means default mode and no errors' => sub {
	is_deeply( [ $errors_for->( undef, undef ) ], [], 'nothing to check' );
};

subtest 'a threshold without holders is refused' => sub {
	has_error( [ $errors_for->( undef, 3 ) ], qr/seal_threshold.*without.*seal_holders/, 'names the stray threshold' );
};

# --- well-formed holder lists ----------------------------------------------------

subtest 'three holders with the default threshold pass' => sub {
	is_deeply( [ $errors_for->( holders(3), undef ) ], [], 'no errors' );
};

subtest 'five holders with a threshold of 3 pass' => sub {
	is_deeply( [ $errors_for->( holders(5), 3 ) ], [], 'no errors' );
};

subtest 'a lowercase fingerprint passes' => sub {
	my $list = holders(3);
	$list->[0]{fingerprint} = lc( 'ABCDEF0123456789ABCDEF0123456789ABCDEF01' );
	is_deeply( [ $errors_for->( $list, 2 ) ], [], 'no errors' );
};

# --- each rule ---------------------------------------------------------------------

subtest 'seal_holders must be a list' => sub {
	has_error( [ $errors_for->( { name => 'x' }, 3 ) ], qr/seal_holders must be a list/, 'refuses a map' );
};

subtest 'every holder needs a name, a fingerprint, and a key' => sub {
	for my $field (qw/name fingerprint pgp_public_key/) {
		my $list = holders(3);
		delete $list->[1]{$field};
		has_error( [ $errors_for->( $list, 2 ) ], qr/holder 2\b.*\bno $field\b/, "refuses a holder with no $field" );

		$list = holders(3);
		$list->[1]{$field} = '  ';
		has_error( [ $errors_for->( $list, 2 ) ], qr/holder 2\b.*\bno $field\b/, "refuses a holder with a blank $field" );
	}
};

subtest 'a holder must be a map' => sub {
	my $list = holders(3);
	$list->[2] = 'holder-three';
	has_error( [ $errors_for->( $list, 2 ) ], qr/holder 3 must be a map/, 'refuses a bare string' );
};

subtest 'a fingerprint must be 40 hex characters' => sub {
	for my $bad ( 'ABCDEF', ( 'A' x 41 ), ( 'G' x 40 ), 'ABCD EF01 2345 6789 ABCD EF01 2345 6789 ABCD EF01' ) {
		my $list = holders(3);
		$list->[0]{fingerprint} = $bad;
		has_error( [ $errors_for->( $list, 2 ) ], qr/holder 1\b.*fingerprint.*40 hex/, "refuses '$bad'" );
	}
};

subtest 'two holders cannot share a fingerprint' => sub {
	my $list = holders(3);
	$list->[2]{fingerprint} = lc $list->[0]{fingerprint};
	has_error( [ $errors_for->( $list, 2 ) ], qr/holders 1 and 3 share a fingerprint/, 'refuses the duplicate, ignoring case' );
};

subtest 'two holders cannot share a key under different fingerprints' => sub {
	my $list = holders(3);
	$list->[2]{pgp_public_key} = $list->[0]{pgp_public_key};
	has_error( [ $errors_for->( $list, 2 ) ], qr/holders 1 and 3 share a pgp_public_key/, 'refuses the same key twice' );
};

# A new-format OpenPGP packet: the tag byte, a one-octet length, the body.
sub packet { my ( $tag, $body ) = @_; return chr( 0xC0 | $tag ) . chr( length $body ) . $body }

subtest 'the same primary key exported twice counts as one holder' => sub {
	require MIME::Base64;
	my $primary = packet( 6, "\x04throwaway-primary-key-material" );
	my $list    = holders(3);
	$list->[0]{pgp_public_key} = MIME::Base64::encode_base64( $primary . packet( 13, 'Holder <a@example.test>' ), '' );
	$list->[1]{pgp_public_key} = MIME::Base64::encode_base64( $primary . packet( 13, 'Holder <b@example.test>' ), '' );
	has_error( [ $errors_for->( $list, 2 ) ], qr/holders 1 and 2 share a pgp_public_key/, 'compares the primary key packet, not the whole export' );

	$list->[1]{pgp_public_key} = MIME::Base64::encode_base64( packet( 6, "\x04another-primary-key" ) . packet( 13, 'B' ), '' );
	is_deeply( [ $errors_for->( $list, 2 ) ], [], 'different primary keys pass' );
};

subtest 'the threshold cannot exceed the distinct holders' => sub {
	my $list = holders(4);
	$list->[3]{pgp_public_key} = $list->[0]{pgp_public_key};
	has_error( [ $errors_for->( $list, 4 ) ], qr/seal_threshold of 4 is more than the 3 distinct holder keys/, 'refuses 4 of 3 distinct' );
	my @errors = $errors_for->( $list, 3 );
	ok( !( grep {/distinct holder keys/} @errors ), 'a threshold the distinct keys can meet only reports the duplicate' );
};

subtest 'a key must be base64 with no spaces or line breaks' => sub {
	my $list = holders(3);
	$list->[1]{pgp_public_key} = "dGhyb3dh\nd2F5";
	has_error( [ $errors_for->( $list, 2 ) ], qr/holder 2\b.*pgp_public_key.*base64/, 'refuses a wrapped key' );
};

subtest 'there must be at least three holders' => sub {
	has_error( [ $errors_for->( holders(2), 2 ) ], qr/at least 3 holders/, 'refuses two holders' );
};

subtest 'the threshold must be between 2 and the holder count' => sub {
	has_error( [ $errors_for->( holders(3), 1 ) ],     qr/seal_threshold.*between 2 and 3/, 'refuses 1' );
	has_error( [ $errors_for->( holders(3), 4 ) ],     qr/seal_threshold.*between 2 and 3/, 'refuses more than the holders' );
	has_error( [ $errors_for->( holders(3), 'two' ) ], qr/seal_threshold.*between 2 and 3/, 'refuses a non-number' );
	has_error( [ $errors_for->( holders(5), 2.5 ) ],   qr/seal_threshold.*between 2 and 5/, 'refuses a fraction' );
	is_deeply( [ $errors_for->( holders(3), 3 ) ], [], 'accepts the holder count' );
	is_deeply( [ $errors_for->( holders(3), 2 ) ], [], 'accepts 2' );
};

# --- the check hook itself ------------------------------------------------------------

package MockCheckEnv {
	sub new { my ( $c, %p ) = @_; bless { params => \%p }, $c }
	sub lookup {
		my ( $self, $key, $default ) = @_;
		my ($name) = $key =~ /^params\.(.+)$/;
		return exists $self->{params}{$name} ? $self->{params}{$name} : $default;
	}
}

package main;

sub run_check {
	my (%params) = @_;
	local $ENV{GENESIS_CLOUD_CONFIG};
	my $self = bless { env => MockCheckEnv->new(%params) }, 'Genesis::Hook::Check::Openbao';
	return $self->perform;
}

subtest 'the check hook passes an environment without holders' => sub {
	is( run_check(), 1, 'passes' );
};

subtest 'the check hook passes a well-formed holder list' => sub {
	is( run_check( seal_holders => holders(3), seal_threshold => 2 ), 1, 'passes' );
};

subtest 'the check hook fails a malformed holder list' => sub {
	is( run_check( seal_holders => holders(2) ), 0, 'fails too few holders' );
	is( run_check( seal_threshold => 3 ), 0, 'fails a threshold without holders' );
};

done_testing;
