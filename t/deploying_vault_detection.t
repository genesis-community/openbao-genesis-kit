#!/usr/bin/env perl
# Coverage for deploying_vault_is_cluster in hooks/_seal_custody.pm.
#
# The kit never reads a share from, or writes one to, the OpenBAO the share
# unseals, so it has to know whether the deploying vault is this cluster.
# It resolves both sides to canonical IP addresses, and it also counts the
# default openbao.bosh domain and the cluster_id that sys/health reports,
# which makes it wider than Genesis core's static-IP test.  Only that
# narrower test, genesis_unseals_after_deploy, lets pre-deploy hand the
# unseal to Genesis core.  It answers 1 (this cluster),
# 0 (somewhere else), or undef when it cannot tell, and each caller then
# takes its own safe side.
#
# Name resolution is stubbed with a fixed table, so no test asks real DNS.
#
# Requires the real genesis Perl library on GENESIS_LIB or ~/.genesis/lib,
# same as the hooks themselves expect.

use v5.20;
use warnings;
use FindBin;
use Test::More;

require "$FindBin::Bin/../hooks/_seal_custody.pm";

my %DNS = (
	'vault.mgmt.example' => ['10.0.20.6'],
	'openbao.bosh'       => ['10.0.20.200'],
	'vault.lb.example'   => ['10.9.9.9'],
	'other.example'      => ['10.99.0.10'],
);

{
	no warnings 'redefine';
	*Genesis::Hook::_seal_custody::Openbao::_lookup_name = sub { @{ $DNS{ lc $_[0] } // [] } };
	*Service::Vault::find_by_target = sub { return () };
}

package MockEnv {
	sub new { my ( $c, %p ) = @_; bless { params => {%p} }, $c }
	sub name { 'lab-openbao' }
	sub lookup {
		my ( $self, $key, $default ) = @_;
		return $self->{params}{$key} if exists $self->{params}{$key};
		my ($name) = $key =~ /^params\.(.+)$/;
		return exists $self->{params}{$name} ? $self->{params}{$name} : $default;
	}
}
package MockTarget { sub new { bless { url => $_[1] }, $_[0] } sub url { $_[0]{url} } }

package main;

my @NODES = ( '10.0.20.5', '10.0.20.6', '10.0.20.7' );
sub is_cluster { Genesis::Hook::_seal_custody::Openbao::deploying_vault_is_cluster(@_) }

subtest 'a node IP, with a port and in any spelling, is this cluster' => sub {
	is( is_cluster( MockEnv->new, 'https://10.0.20.5:8200', nodes => \@NODES ), 1, 'a node IP' );
	is( is_cluster( MockEnv->new, 'https://user:secret@10.0.20.7', nodes => \@NODES ), 1, 'with userinfo in the URL' );
};

subtest 'IPv6 addresses compare in canonical form, brackets or not' => sub {
	is( is_cluster( MockEnv->new, 'https://[2001:DB8::5]:8200', nodes => ['2001:db8:0:0::5'] ), 1, 'bracketed URL host against a bare node address' );
	is( is_cluster( MockEnv->new, 'https://[2001:db8::9]', nodes => ['2001:db8::5'] ), 0, 'a different IPv6 address is elsewhere' );
};

subtest 'node URLs bracket IPv6 addresses once' => sub {
	my $node_url = \&Genesis::Hook::_seal_custody::Openbao::node_url;
	is( $node_url->('10.0.20.5'),        'https://10.0.20.5',      'IPv4 stays bare' );
	is( $node_url->('2001:db8::5'),      'https://[2001:db8::5]',  'IPv6 gets brackets' );
	is( $node_url->('[2001:db8::5]'),    'https://[2001:db8::5]',  'brackets are not doubled' );
	my %ids = ( 'https://[2001:db8::9]:8200' => 'cluster-a', 'https://[2001:db8::5]' => 'cluster-a' );
	my $health = sub { exists $ids{ $_[0] } ? { cluster_id => $ids{ $_[0] } } : undef };
	is( is_cluster( MockEnv->new, 'https://[2001:db8::9]:8200', nodes => ['[2001:db8::5]'], health => $health ), 1,
		'asks a bracketed IPv6 node for its cluster_id' );
};

subtest 'a name that resolves to a node is this cluster' => sub {
	is( is_cluster( MockEnv->new, 'https://vault.mgmt.example:443', nodes => \@NODES ), 1, 'resolves the deploying vault name' );
};

subtest 'the default openbao.bosh domain counts when openbao_domain is unset' => sub {
	is( is_cluster( MockEnv->new, 'https://openbao.bosh', nodes => \@NODES ), 1, 'the default domain' );
	is( is_cluster( MockEnv->new( openbao_domain => 'vault.lb.example' ), 'https://openbao.bosh', nodes => \@NODES ), 0,
		'a set openbao_domain replaces the default' );
	is( is_cluster( MockEnv->new( openbao_domain => 'vault.lb.example' ), 'https://10.9.9.9', nodes => \@NODES ), 1,
		'the set domain resolves to the deploying vault' );
};

subtest 'static IP ranges are expanded' => sub {
	is_deeply(
		[ Genesis::Hook::_seal_custody::Openbao::static_ips( [ { networks => [ { static_ips => ['10.0.20.5 - 10.0.20.7'] } ] } ] ) ],
		[@NODES], 'a range becomes each address'
	);
};

subtest 'a matching cluster_id is this cluster, even behind a load balancer' => sub {
	my %ids = ( 'https://vault.lb.example' => 'cluster-a', 'https://10.0.20.6' => 'cluster-a' );
	my $health = sub { exists $ids{ $_[0] } ? { cluster_id => $ids{ $_[0] } } : undef };
	is( is_cluster( MockEnv->new, 'https://vault.lb.example', nodes => \@NODES, health => $health ), 1, 'same cluster_id' );

	$ids{'https://10.0.20.6'} = 'cluster-b';
	is( is_cluster( MockEnv->new, 'https://vault.lb.example', nodes => \@NODES, health => $health ), 0, 'a different cluster_id is elsewhere' );
};

subtest 'a deploying vault with a cluster_id is not placed elsewhere while nodes are silent' => sub {
	my %answer = ( 'https://vault.lb.example' => { cluster_id => 'cluster-a', initialized => 1, sealed => 0 } );
	my $health = sub { $answer{ $_[0] } };
	is( is_cluster( MockEnv->new, 'https://vault.lb.example', nodes => \@NODES, health => $health ), undef,
		'no node answers, so the open vault may be this cluster behind a load balancer' );

	$answer{'https://10.0.20.5'} = { initialized => 1, sealed => 1 };
	$answer{'https://10.0.20.6'} = { initialized => 1, sealed => 1 };
	is( is_cluster( MockEnv->new, 'https://vault.lb.example', nodes => \@NODES, health => $health ), undef,
		'one node is silent and may be the open one behind it' );

	$answer{'https://10.0.20.7'} = { initialized => 0, sealed => 1 };
	is( is_cluster( MockEnv->new, 'https://vault.lb.example', nodes => \@NODES, health => $health ), 0,
		'every node answers sealed or uninitialized, so none is the open vault' );

	%answer = ( 'https://vault.lb.example' => { cluster_id => 'cluster-a' }, 'https://10.0.20.6' => { cluster_id => 'cluster-b' } );
	is( is_cluster( MockEnv->new, 'https://vault.lb.example', nodes => \@NODES, health => $health ), 0,
		'one node with another cluster_id speaks for the whole cluster' );

	%answer = ( 'https://10.0.20.5' => { initialized => 1, sealed => 0 } );
	is( is_cluster( MockEnv->new, 'https://vault.lb.example', nodes => \@NODES, health => $health ), 0,
		'a deploying vault with no cluster_id cannot be compared, so the addresses decide' );
};

subtest 'a deploying vault at another address is elsewhere' => sub {
	is( is_cluster( MockEnv->new, 'https://10.99.0.10:8200', nodes => \@NODES ), 0, 'another IP' );
	is( is_cluster( MockEnv->new, 'https://other.example', nodes => \@NODES ), 0, 'a name for another IP' );
};

subtest 'the env-name safe target does not make the deploying vault this cluster' => sub {
	no warnings 'redefine';
	local *Service::Vault::find_by_target = sub { return ( MockTarget->new('https://10.99.0.10:8200') ) };
	is( is_cluster( MockEnv->new, 'https://10.99.0.10:8200', nodes => \@NODES ), 0, 'a target pointed at the deploying vault is ignored' );
};

subtest 'it cannot tell when either side has no address' => sub {
	is( is_cluster( MockEnv->new, 'https://nowhere.invalid', nodes => \@NODES ), undef, 'the deploying vault name does not resolve' );
	is( is_cluster( MockEnv->new, undef, nodes => \@NODES ), undef, 'there is no deploying vault URL' );
	is( is_cluster( MockEnv->new( openbao_domain => 'nowhere.invalid' ), 'https://10.99.0.10', nodes => [] ), undef,
		'no node address and no resolvable domain' );
};

# --- genesis_unseals_after_deploy: the rule Genesis core itself applies ---------

sub genesis_unseals { Genesis::Hook::_seal_custody::Openbao::genesis_unseals_after_deploy(@_) }

subtest 'Genesis unseals a vault after its deploy only at one of the static IPs' => sub {
	is( genesis_unseals( MockEnv->new, 'https://10.0.20.5:8200', nodes => \@NODES ), 1, 'a static IP' );
	is( genesis_unseals( MockEnv->new, 'https://vault.mgmt.example', nodes => \@NODES ), 1, 'a name that resolves to a static IP' );
	is( genesis_unseals( MockEnv->new, 'https://10.99.0.10', nodes => \@NODES, vault_nodes => ['https://10.0.20.6:8200'] ), 1,
		'a node that safe status lists for the deploying vault' );
	is( genesis_unseals( MockEnv->new, 'https://openbao.bosh', nodes => \@NODES ), 0, 'not through the openbao.bosh default domain' );
	is( genesis_unseals( MockEnv->new( openbao_domain => 'vault.lb.example' ), 'https://vault.lb.example', nodes => \@NODES ), 0,
		'not through openbao_domain' );
	my $health = sub { { cluster_id => 'cluster-a' } };
	is( genesis_unseals( MockEnv->new, 'https://vault.lb.example', nodes => \@NODES, health => $health ), 0,
		'not through a matching cluster_id' );
	is( genesis_unseals( MockEnv->new, 'https://10.99.0.10', nodes => \@NODES ), 0, 'not at another address' );
	is( genesis_unseals( MockEnv->new, undef, nodes => \@NODES ), 0, 'not without a URL' );
	is( genesis_unseals( MockEnv->new, 'https://10.0.20.5', nodes => [] ), 0, 'not without static IPs' );
};

subtest 'genesis.unseal_vault_after_deploy set to false stops Genesis from unsealing' => sub {
	require JSON::PP;
	for my $case ( [ 'a YAML false', JSON::PP::false() ], [ 'zero', 0 ], [ 'the word false', 'false' ], [ 'the word no', 'no' ], [ 'an empty value', '' ] ) {
		my ( $label, $value ) = @$case;
		is( genesis_unseals( MockEnv->new( 'genesis.unseal_vault_after_deploy' => $value ), 'https://10.0.20.5', nodes => \@NODES ), 0, $label );
	}
	is( genesis_unseals( MockEnv->new( 'genesis.unseal_vault_after_deploy' => JSON::PP::true() ), 'https://10.0.20.5', nodes => \@NODES ), 1,
		'set to true, Genesis still needs a static IP match, and has one here' );
	is( genesis_unseals( MockEnv->new( 'genesis.unseal_vault_after_deploy' => JSON::PP::true() ), 'https://10.99.0.10', nodes => \@NODES ), 0,
		'set to true, Genesis unseals the deploying vault, which is not proven to be this cluster' );
};

done_testing;
