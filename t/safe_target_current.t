#!/usr/bin/env perl
# Naming the cluster in safe must not move safe's current target.
#
# `safe target URL ALIAS` also makes ALIAS the current target, and when a
# repo names no secrets provider, Genesis checks the current target before
# every command and stops when it is sealed.  Init and post-deploy point the
# env-name alias at a new, sealed node, so the next command, including the
# `do unseal` init prints, failed with "Could not connect to vault".  These
# tests drive the helper and post-deploy's _ensure_target against a run()
# stub that keeps safe's current target the way safe does.

use v5.20;
use warnings;
use FindBin;
use Test::More;
use JSON::PP;

require "$FindBin::Bin/../hooks/post-deploy.pm";

# fake_safe_targets - a run() that keeps safe's targets and current target
sub fake_safe_targets {
	my (%o) = @_;
	my $state = { current => $o{current}, targets => { map { ( $_ => 1 ) } @{ $o{targets} // [] } }, calls => [] };
	my $run = sub {
		my $opts = ref( $_[0] ) eq 'HASH' ? shift : {};
		my @args = @_;
		push @{ $state->{calls} }, { opts => $opts, args => [@args], cmd => join( ' ', @args ) };
		return ( '', 1, '' ) unless @args >= 2 && $args[0] eq 'safe' && $args[1] eq 'target';
		my @rest = grep { $_ ne '--no-strongbox' && $_ ne '-k' } @args[ 2 .. $#args ];
		if ( "@rest" eq '--json' ) {
			return ( '', 0, '' ) unless defined $state->{current};
			return ( encode_json( { name => $state->{current}, url => "https://$state->{current}" } ), 0, '' );
		}
		if ( @rest == 2 ) {
			return ( '', 1, '!! could not target' ) if $o{fail_alias};
			$state->{targets}{ $rest[1] } = $rest[0];
			$state->{current} = $rest[1];
			return ( '', 0, '' );
		}
		if ( @rest == 1 ) {
			return ( '', 1, "!! unknown target $rest[0]" ) unless $state->{targets}{ $rest[0] };
			$state->{current} = $rest[0];
			return ( '', 0, '' );
		}
		return ( '', 1, '' );
	};
	return ( $state, $run );
}

my $name_target = \&Genesis::Hook::Openbao::SealCustody::name_target;

subtest 'puts back the target that was current' => sub {
	my ( $state, $run ) = fake_safe_targets( current => 'ocfp-lab-mgmt', targets => ['ocfp-lab-mgmt'] );
	my ( $rc, $current ) = $name_target->( $run, 'lab-openbao', 'https://10.0.20.5', 'mgmt-vault' );
	is( $rc, 0, 'names the cluster' );
	is( $state->{targets}{'lab-openbao'}, 'https://10.0.20.5', 'points the alias at the node' );
	is( $state->{current}, 'ocfp-lab-mgmt', 'leaves the earlier target current' );
	is( $current, 'ocfp-lab-mgmt', 'and says which one it is' );
};

subtest 'makes the deploying vault current when the alias was current' => sub {
	my ( $state, $run ) = fake_safe_targets( current => 'lab-openbao', targets => [ 'lab-openbao', 'mgmt-vault' ] );
	my ( $rc, $current ) = $name_target->( $run, 'lab-openbao', 'https://10.0.20.5', 'mgmt-vault' );
	is( $rc, 0, 'names the cluster' );
	is( $state->{current}, 'mgmt-vault', 'never leaves the sealed cluster current' );
	is( $current, 'mgmt-vault', 'and says which one it is' );
};

subtest 'makes the deploying vault current when nothing was' => sub {
	my ( $state, $run ) = fake_safe_targets( targets => ['mgmt-vault'] );
	$name_target->( $run, 'lab-openbao', 'https://10.0.20.5', 'mgmt-vault' );
	is( $state->{current}, 'mgmt-vault', 'targets the deploying vault' );
};

subtest 'says when it could not put a target back' => sub {
	my ( $state, $run ) = fake_safe_targets( current => 'lab-openbao' );
	my ( $rc, $current ) = $name_target->( $run, 'lab-openbao', 'https://10.0.20.5', 'not-a-target' );
	is( $rc, 0, 'still names the cluster' );
	is( $current, undef, 'answers no current target' );
};

subtest 'reads the current target the way Genesis does' => sub {
	my ( $state, $run ) = fake_safe_targets( current => 'ocfp-lab-mgmt', targets => ['ocfp-lab-mgmt'] );
	local $ENV{SAFE_TARGET} = 'lab-openbao';
	$name_target->( $run, 'lab-openbao', 'https://10.0.20.5', 'mgmt-vault' );
	my ($read) = grep { $_->{cmd} eq 'safe target --json' } @{ $state->{calls} };
	ok( $read, 'asks safe for its current target' );
	is_deeply( [ @{ $read->{opts}{env} }{qw/VAULT_ADDR SAFE_TARGET/} ], [ '', '' ], 'with VAULT_ADDR and SAFE_TARGET cleared' );
};

subtest 'reports a failure to name the cluster and still puts the target back' => sub {
	my ( $state, $run ) = fake_safe_targets( current => 'ocfp-lab-mgmt', targets => ['ocfp-lab-mgmt'], fail_alias => 1 );
	my ($rc) = $name_target->( $run, 'lab-openbao', 'https://10.0.20.5', 'mgmt-vault' );
	isnt( $rc, 0, 'reports the failure' );
	is( $state->{current}, 'ocfp-lab-mgmt', 'leaves the earlier target current' );
};

subtest 'reports a failure to name the cluster when no target can be put back' => sub {
	my ( $state, $run ) = fake_safe_targets( fail_alias => 1 );
	my ( $rc, $current ) = $name_target->( $run, 'lab-openbao', 'https://10.0.20.5', undef );
	isnt( $rc, 0, 'reports the failure' );
	is( $current, undef, 'and no current target' );
};

# --- post-deploy -------------------------------------------------------------------

package MockBosh { sub new { bless {}, shift } sub alias { 'lab' } sub deployment { 'lab-openbao' } }
package MockVault { sub new { bless {}, shift } sub name { 'mgmt-vault' } }
package MockEnv   { sub new { bless {}, shift } sub bosh { MockBosh->new } sub vault { MockVault->new } }
package main;

subtest 'post-deploy names a new cluster without moving the current target' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local $ENV{GENESIS_ENVIRONMENT} = 'lab-openbao';
	my ( $state, $run ) = fake_safe_targets( current => 'ocfp-lab-mgmt', targets => [ 'ocfp-lab-mgmt', 'mgmt-vault' ] );
	local *Genesis::Hook::PostDeploy::Openbao::run = sub {
		my $opts = ref( $_[0] ) eq 'HASH' ? $_[0] : {};
		my $cmd  = join( ' ', grep { !ref } @_ );
		return ( '', 1, '' ) if $cmd =~ /vault status/;
		return ( encode_json( { Tables => [ { Rows => [ { ips => '10.0.20.5' }, { ips => '10.0.24.5' } ] } ] } ), 0, '' )
			if $cmd =~ /^bosh .* vms --json$/;
		return $run->(@_);
	};
	local *Genesis::Hook::PostDeploy::Openbao::info = sub { };
	local *Genesis::Hook::PostDeploy::Openbao::env  = sub { MockEnv->new };

	bless( {}, 'Genesis::Hook::PostDeploy::Openbao' )->_ensure_target;

	is( $state->{targets}{'lab-openbao'}, 'https://10.0.20.5', 'points the alias at the first node' );
	is( $state->{current}, 'ocfp-lab-mgmt', 'leaves the earlier target current' );
};

done_testing;
