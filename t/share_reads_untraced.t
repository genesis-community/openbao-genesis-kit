#!/usr/bin/env perl
# No unseal share may reach a Genesis log.
#
# Genesis traces every command it runs, and with TRACE logging on it also
# writes what the command printed.  Service::Vault's get asks safe not to
# trace the secret, but Genesis 3.2.0 and some later builds then parse it
# with load_yaml, which runs `spruce json` through the same traced run and
# writes the parsed secret, shares and all, to the log.  The kit's readers
# must keep every share out of the log on every Genesis build it supports.
#
# These tests run the real Service::Vault of the Genesis library under test
# against a fake safe, turn on a TRACE log file, drive each place the kit
# reads or writes shares, and look for every share in that log.  A failure
# says how many shares leaked and never prints one.

use v5.20;
use warnings;
use FindBin;
use Test::More;
use File::Temp qw(tempdir);
use Digest::SHA ();
use lib "$FindBin::Bin/lib";
use FakeSafe;

require "$FindBin::Bin/../hooks/pre-deploy.pm";
require "$FindBin::Bin/../hooks/addon-unseal~u.pm";
require "$FindBin::Bin/../hooks/addon-init~i.pm";

sub share { unpack( 'H*', Digest::SHA::sha256( $_[0] ) ) . '01' }

my @SHARES = map { share("untraced-$_") } 1 .. 3;
my $KEYS   = 'secret/lab/openbao/vault/seal/keys';
my $STORED = { data => { map { ( "key$_" => $SHARES[ $_ - 1 ] ) } 1 .. 3 } };

my $tmp = tempdir( CLEANUP => 1 );
my $log = "$tmp/trace.log";
Genesis::logger()->configure_log(
	$log,
	level      => 'TRACE',
	style      => 'plain',
	timestamp  => 1,
	lifespan   => 'forever',
	show_stack => 'default',
);

sub logged {
	open( my $fh, '<', $log ) or return '';
	local $/;
	return scalar <$fh>;
}

# mark - where the log ends now, so a check sees only what came after
sub mark { return length( logged() ) }

# leaked - how many shares the log holds after a mark, and never which ones
sub leaked {
	my ($from) = @_;
	my $text = substr( logged(), $from // 0 );
	return scalar grep { index( $text, $_ ) >= 0 } @SHARES;
}

# Genesis 3.2.0 has no read_flattened_secret, so the kit reads it another
# way.  Hiding the method from can() runs that path on any library.
package OldGenesisVault {
	our @ISA = ('Service::Vault');
	sub can { my ( $self, $m ) = @_; return undef if $m eq 'read_flattened_secret'; return $self->SUPER::can($m) }
}

package MockEnv {
	sub new { my ( $c, %a ) = @_; bless {%a}, $c }
	sub name         { 'lab-openbao' }
	sub secrets_base { '/secret/lab/openbao/' }
	sub lookup       { $_[2] }
}

package main;

subtest 'the trace log is on' => sub {
	Genesis::trace("untraced marker");
	like( logged(), qr/untraced marker/, 'a trace line reaches the log file' );
};

for my $class (qw/Service::Vault OldGenesisVault/) {
	my $vault = sub {
		my (%paths) = @_;
		FakeSafe::start(%paths);
		return bless { url => 'https://10.99.0.10:8200', name => 'mgmt-vault' }, $class;
	};

	subtest "reading the shares writes none to the log ($class)" => sub {
		my $from = mark();
		my $v    = $vault->( $KEYS => $STORED );
		my ( $data, $failed ) = Genesis::Hook::_seal_custody::Openbao::read_secret( $v, $KEYS );
		ok( ref($data) eq 'HASH' && !grep( { ( $data->{"key$_"} // '' ) ne $SHARES[ $_ - 1 ] } 1 .. 3 ), 'reads every share' );
		is( $failed, undef, 'with no failure' );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::secret_exists( $v, $KEYS ) ], [ 1, undef ], 'finds the secret' );
		( $data, $failed ) = bless( {}, 'Genesis::Hook::PreDeploy::Openbao' )->_read_secret( $v, $KEYS );
		ok( ref($data) eq 'HASH' && scalar( keys %$data ) == 3, 'the deploy gate reads the shares' );
		is( leaked($from), 0, 'the log holds no share' );
		FakeSafe::stop();
	};

	subtest "init writes and reads back the shares without logging one ($class)" => sub {
		my $from = mark();
		my $v    = $vault->();
		my $init = bless {}, 'Genesis::Hook::Addon::Openbao::Init';
		is( $init->_store_shares( $v, "/$KEYS", [@SHARES] ), 1, 'stores the shares and reads them back unchanged' );
		ok( ( grep {/\bset\b/} FakeSafe::calls() ), 'wrote them through safe' );
		is( leaked($from), 0, 'the log holds no share' );
		FakeSafe::stop();
	};

	subtest "unseal reads the backup shares without logging one ($class)" => sub {
		no strict 'refs';
		no warnings 'redefine', 'once';
		local *Genesis::Hook::_seal_custody::Openbao::_lookup_name = sub { return () };
		local *Genesis::Hook::Addon::Openbao::Unseal::run         = sub { return ( '', 1 ) };
		local *Genesis::Hook::Addon::Openbao::Unseal::env         = sub { $_[0]->{env_obj} };
		local *Genesis::Hook::Addon::Openbao::Unseal::vault       = sub { $_[0]->{vault_obj} };

		my $from = mark();
		my $v    = $vault->( $KEYS => $STORED );
		my $self = bless { env_obj => MockEnv->new, vault_obj => $v }, 'Genesis::Hook::Addon::Openbao::Unseal';
		my $keys = $self->_load_backup_seal_keys( [ { index => 0, ip => '10.0.20.5' } ] );
		ok( ref($keys) eq 'ARRAY' && "@$keys" eq "@SHARES", 'returns the backup shares in order' );
		is( leaked($from), 0, 'the log holds no share' );
		FakeSafe::stop();
	};
}

done_testing;
