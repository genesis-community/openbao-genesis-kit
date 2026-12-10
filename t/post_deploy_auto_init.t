#!/usr/bin/env perl
# Coverage for _auto_init_if_needed in hooks/post-deploy.pm.
#
# When the init addon has initialized the cluster and stored its shares but
# then reports failure, as safe init does when it exits non-zero after
# initializing, post-deploy must not tell the operator to initialize again.
# A second init is refused, and the shares init kept in memory still open
# every node.
#
# A fresh cluster that post-deploy leaves uninitialized, because it could
# not run init or init refused, fails the deploy, so the operator learns
# of it from the exit code. Followers report themselves uninitialized
# until they join, so fresh means every node answers uninitialized, the
# same rule init itself applies, and a cluster post-deploy cannot see
# into only gets a warning.
#
# Requires the real genesis Perl library on GENESIS_LIB or ~/.genesis/lib,
# same as the hooks themselves expect.

use v5.20;
use warnings;
use FindBin;
use Test::More;
use lib "$FindBin::Bin/lib";
use FakeBosh;

require "$FindBin::Bin/../hooks/post-deploy.pm";
require "$FindBin::Bin/../hooks/addon-init~i.pm";

local $ENV{GENESIS_ENVIRONMENT} = 'lab-openbao';

package MockKit { sub new { bless {}, shift } sub path { "$FindBin::Bin/../$_[1]" } }

package FakeInit {
	sub new     { my ( $c, %a ) = @_; bless {%a}, $c }
	sub perform { $_[0]{rc} }
}

package MockEnv { sub new { my ( $c, %a ) = @_; bless {%a}, $c } sub bosh { $_[0]{bosh} } }

package main;

# What `safe -T ENV vault status` prints for a node that is not initialized.
# The engine exits 2 for it, so safe exits 1 and says "!! exit status 2".
sub uninitialized_status {
	return join( "\n",
		'Key                Value',
		'---                -----',
		'Seal Type          shamir',
		'Initialized        false',
		'Sealed             true',
		'Total Shares       0',
		'Threshold          0',
		'Unseal Progress    0/0',
		'Unseal Nonce       n/a',
		'Version            2.7.3',
		'HA Enabled         true' );
}

# auto_init - run _auto_init_if_needed with an init addon that returns rc
# and leaves the given fields behind.
sub auto_init {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	my ( @messages, @unsealed );
	local *Genesis::Hook::PostDeploy::Openbao::run  = sub { return ( uninitialized_status(), 1, "!! exit status 2\n" ) };
	local *Genesis::Hook::PostDeploy::Openbao::info = sub {
		my $fmt = shift // '';
		push @messages, @_ ? sprintf( $fmt, @_ ) : $fmt;
	};
	local *Genesis::Hook::PostDeploy::Openbao::_unseal_all_nodes = sub { push @unsealed, $_[1]; 1 };
	local *Genesis::Hook::Addon::Openbao::Init::init = sub { FakeInit->new(%o) };

	my $self = bless { kit => MockKit->new, env => undef, interactive => 0 }, 'Genesis::Hook::PostDeploy::Openbao';
	$self->_auto_init_if_needed;
	return { text => join( "\n", @messages ), unsealed => \@unsealed };
}

subtest 'a failed init that never initialized says to initialize manually' => sub {
	my $r = auto_init( rc => 0 );
	like( $r->{text}, qr/initialize manually/, 'points at init' );
	is( scalar @{ $r->{unsealed} }, 0, 'unseals nothing' );
};

subtest 'an init that stored its shares and then failed does not say to initialize again' => sub {
	my $r = auto_init( rc => 0, initialized => 1, seal_keys => ['FAKESHAREONE'] );
	unlike( $r->{text}, qr/initialize manually|do init/, 'never points at init' );
	like( $r->{text}, qr/initialized/, 'says the cluster is initialized' );
	is_deeply( $r->{unsealed}, [ ['FAKESHAREONE'] ], 'still unseals every node with the shares init kept' );
};

subtest 'a holder-mode init that failed after initializing says to unseal' => sub {
	my $r = auto_init( rc => 0, initialized => 1 );
	unlike( $r->{text}, qr/initialize manually|do init/, 'never points at init' );
	like( $r->{text}, qr/do unseal/, 'points at unseal' );
};

subtest 'an init whose answer was lost points at nothing else' => sub {
	my $r = auto_init( rc => 0, initialized => 1, answer_lost => 1 );
	unlike( $r->{text}, qr/do unseal|do init/, 'never points at unseal or init, which cannot help' );
};

subtest 'a successful init unseals with its shares' => sub {
	my $r = auto_init( rc => 1, initialized => 1, seal_keys => ['FAKESHAREONE'] );
	like( $r->{text}, qr/initialized successfully/, 'reports success' );
	is_deeply( $r->{unsealed}, [ ['FAKESHAREONE'] ], 'unseals every node' );
};

# post_deploy - run the whole hook after a deploy that BOSH reports as a
# success. The env has no safe target unless target is set, as for any
# fresh env. nodes maps each node IP to what its sys/init says: 'false',
# 'true', or 'silent'. after does the same once init has run. init gives
# the init addon's rc and the fields it leaves behind, and with no init
# the addon must not run.
sub post_deploy {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local $ENV{GENESIS_DEPLOY_RC} = 0;
	my %nodes = %{ $o{nodes} // {} };
	my ( @messages, @cmds, $inits, $doomsday );
	local *Genesis::Hook::PostDeploy::Openbao::run = sub {
		my $opts = ref( $_[0] ) eq 'HASH' ? shift : {};
		my $cmd  = join( ' ', @_ );
		push @cmds, $cmd;
		if ( $cmd =~ /^safe -T lab-openbao vault status/ ) {
			return ( '', 1, "!! Target 'lab-openbao' (from -T) not found in ~/.saferc\n" ) unless $o{target};
			return ( uninitialized_status(), 1, "!! exit status 2\n" ) if $cmd =~ /status$/;
			return ( '{"type":"shamir","initialized":false,"sealed":true,"t":0,"n":0}', 1, "!! exit status 2\n" );
		}
		if ( $cmd =~ m{^curl .*https://([^/\s]+)/v1/sys/init$} ) {
			my $state = $nodes{$1} // 'silent';
			return ( '', 7, '' ) if $state eq 'silent';
			return ( qq({"initialized":$state}), 0, '' );
		}
		return ( '', 1, "!! unexpected command\n" );
	};
	local *Genesis::Hook::PostDeploy::Openbao::info = sub {
		my $fmt = shift // '';
		push @messages, @_ ? sprintf( $fmt, @_ ) : $fmt;
	};
	local *Genesis::Hook::PostDeploy::Openbao::_ensure_target          = sub { };
	local *Genesis::Hook::PostDeploy::Openbao::_unseal_all_nodes       = sub { 1 };
	local *Genesis::Hook::PostDeploy::Openbao::_setup_doomsday_approle = sub { $doomsday++ };
	local *Genesis::Hook::Addon::Openbao::Init::init = sub {
		$inits++;
		die "init must not run\n" unless $o{init};
		my $init = FakeInit->new( %{ $o{init} } );
		%nodes = ( %nodes, %{ $o{after} // {} } );
		return $init;
	};

	my $bosh = FakeBosh->new( %{ $o{bosh} // { ips => [ sort keys %nodes ] } } );
	my $self = bless { kit => MockKit->new, env => MockEnv->new( bosh => $bosh ), interactive => 0 },
		'Genesis::Hook::PostDeploy::Openbao';
	my $rc = $self->perform;
	return {
		rc       => $rc,
		text     => join( "\n", @messages ),
		inits    => $inits // 0,
		doomsday => $doomsday // 0,
		raw_bosh => [ grep {/^bosh\b/} @cmds ],
	};
}

my %FRESH = ( '10.0.20.5' => 'false', '10.0.20.6' => 'false', '10.0.20.7' => 'false' );
my %OPEN  = ( '10.0.20.5' => 'true', '10.0.20.6' => 'true', '10.0.20.7' => 'true' );

subtest 'post-deploy initializes a fresh cluster that safe cannot reach yet' => sub {
	my $r = post_deploy( nodes => {%FRESH}, init => { rc => 1, initialized => 1, unsealed => 1 }, after => {%OPEN} );
	is( $r->{inits}, 1, 'runs init after asking every node itself' );
	ok( $r->{rc}, 'succeeds' );
	is_deeply( $r->{raw_bosh}, [], 'never runs bosh itself' );
};

subtest 'post-deploy fails the deploy when init leaves a fresh cluster uninitialized' => sub {
	my $r = post_deploy( nodes => {%FRESH}, init => { rc => 0 } );
	is( $r->{inits}, 1, 'tries init' );
	ok( !$r->{rc}, 'fails, so the deploy exits non-zero' );
	like( $r->{text}, qr/not initialized/, 'says the cluster is not initialized' );
	like( $r->{text}, qr/genesis lab-openbao do init/, 'names genesis <env> do init' );
	is( $r->{doomsday}, 0, 'sets up nothing on a cluster that cannot answer' );
};

subtest 'post-deploy fails the deploy when init is refused through a working target' => sub {
	my $r = post_deploy( target => 1, nodes => {%FRESH}, init => { rc => 0 } );
	ok( !$r->{rc}, 'fails, so the deploy exits non-zero' );
	like( $r->{text}, qr/genesis lab-openbao do init/, 'names genesis <env> do init' );
};

subtest 'post-deploy only warns when init fails on a cluster with an initialized node' => sub {
	my $r = post_deploy( target => 1, nodes => { %FRESH, '10.0.20.6' => 'true' }, init => { rc => 0 } );
	ok( $r->{rc}, 'succeeds, since followers report uninitialized until they join' );
	like( $r->{text}, qr/initialize manually/, 'still says init failed' );
};

subtest 'post-deploy only warns when a node is silent' => sub {
	my $r = post_deploy( nodes => { %FRESH, '10.0.20.7' => 'silent' } );
	is( $r->{inits}, 0, 'does not try init' );
	ok( $r->{rc}, 'succeeds, since a silent node may be an initialized peer' );
	like( $r->{text}, qr/genesis lab-openbao do init/, 'names genesis <env> do init in case it is fresh' );
};

subtest 'post-deploy only warns when BOSH cannot list the nodes' => sub {
	my $r = post_deploy( bosh => { fail => [ '', 1, "!! director unreachable\n" ] } );
	is( $r->{inits}, 0, 'does not try init' );
	ok( $r->{rc}, 'succeeds, since it cannot tell whether the cluster is fresh' );
	like( $r->{text}, qr/genesis lab-openbao do init/, 'names genesis <env> do init in case it is fresh' );
};

subtest 'post-deploy leaves an initialized cluster alone when safe cannot reach it' => sub {
	my $r = post_deploy( nodes => {%OPEN} );
	is( $r->{inits}, 0, 'does not try init' );
	ok( $r->{rc}, 'succeeds' );
	unlike( $r->{text}, qr/do init/, 'never points at init' );
};

done_testing;
