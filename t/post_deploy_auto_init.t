#!/usr/bin/env perl
# Coverage for _auto_init_if_needed in hooks/post-deploy.pm.
#
# When the init addon has initialized the cluster and stored its shares but
# then reports failure, as safe init does when it exits non-zero after
# initializing, post-deploy must not tell the operator to initialize again.
# A second init is refused, and the shares init kept in memory still open
# every node.
#
# Requires the real genesis Perl library on GENESIS_LIB or ~/.genesis/lib,
# same as the hooks themselves expect.

use v5.20;
use warnings;
use FindBin;
use Test::More;

require "$FindBin::Bin/../hooks/post-deploy.pm";
require "$FindBin::Bin/../hooks/addon-init~i.pm";

local $ENV{GENESIS_ENVIRONMENT} = 'lab-openbao';

package MockKit { sub new { bless {}, shift } sub path { "$FindBin::Bin/../$_[1]" } }

package FakeInit {
	sub new     { my ( $c, %a ) = @_; bless {%a}, $c }
	sub perform { $_[0]{rc} }
}

package main;

# auto_init - run _auto_init_if_needed with an init addon that returns rc
# and leaves the given fields behind.
sub auto_init {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	my ( @messages, @unsealed );
	local *Genesis::Hook::PostDeploy::Openbao::run  = sub { return ( "Initialized  false\n", 0 ) };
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

done_testing;
