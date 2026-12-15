#!/usr/bin/env perl
# Coverage for the seal-key handoff between hooks/pre-deploy.pm and
# hooks/post-deploy.pm.
#
# With standby reads forwarded to the active node, a lone unsealed node
# cannot answer any read until a second node is unsealed and a leader is
# elected. Post-deploy therefore hands the keys pre-deploy saved straight to
# the unseal addon, which submits them to every node's own sys/unseal,
# instead of unsealing the safe target and reading the stored keys back
# through it. Pre-deploy falls back to the init addon's backup copy in the
# deploying vault when the cluster itself cannot answer.
#
# Requires the real genesis Perl library on GENESIS_LIB or ~/.genesis/lib,
# same as the hooks themselves expect.

use v5.20;
use warnings;
use FindBin;
use File::Temp qw(tempdir);
use Test::More;
use JSON::PP;
use Digest::SHA qw(sha256_hex);
use lib "$FindBin::Bin/lib";
use FakeSafe;

require "$FindBin::Bin/../hooks/post-deploy.pm";
require "$FindBin::Bin/../hooks/pre-deploy.pm";
require "$FindBin::Bin/../hooks/addon-unseal~u.pm";
require "$FindBin::Bin/../hooks/addon-init~i.pm";

my $tmp = tempdir( CLEANUP => 1 );

# share - a well-formed share, made from a label so tests can tell shares
# apart. OpenBao splits a 32-byte key into 33-byte shares, and safe init
# stores each in hex, so a share here is 66 hex digits. share_b64 is the
# same share in base64, as OpenBao also prints it.
sub share { unpack( 'H*', Digest::SHA::sha256( $_[0] ) ) . '01' }
sub share_b64 { require MIME::Base64; MIME::Base64::encode_base64( pack( 'H*', share( $_[0] ) ), '' ) }

# No test reaches a real node or real DNS. Pre-deploy's own curl calls find
# nothing unless a test answers them, and the only names that resolve are
# the ones in %DNS.
our %DNS = ( 'vault.mgmt.example' => ['10.0.20.6'] );
{
	no warnings 'redefine', 'once';
	*Genesis::Hook::_seal_custody::Openbao::_lookup_name = sub { @{ $DNS{ lc $_[0] } // [] } };
	*Genesis::Hook::PreDeploy::Openbao::run = sub { return ( '', 7, '' ) };
}

sub write_file {
	my ( $path, $content ) = @_;
	open( my $fh, '>', $path ) or die "cannot write $path: $!";
	print $fh $content;
	close($fh);
}

sub read_file {
	my ($path) = @_;
	open( my $fh, '<', $path ) or die "cannot read $path: $!";
	local $/;
	my $content = <$fh>;
	close($fh);
	return $content;
}

# --- post-deploy: _predeploy_seal_keys ------------------------------------------

subtest '_predeploy_seal_keys reads one well-formed key per line' => sub {
	my $file = "$tmp/predeploy-keys";
	write_file( $file, "KEYONE\n  KEYTWO  \n\nnot a key!\nKEYTHREE=" );
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = $file;

	my $self = bless {}, 'Genesis::Hook::PostDeploy::Openbao';
	is_deeply( $self->_predeploy_seal_keys, [ 'KEYONE', 'KEYTWO', 'KEYTHREE=' ], 'trims, and drops blank or malformed lines' );
};

subtest '_predeploy_seal_keys returns nothing without a datafile' => sub {
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = "$tmp/missing";
	my $self = bless {}, 'Genesis::Hook::PostDeploy::Openbao';
	is_deeply( $self->_predeploy_seal_keys, [], 'returns an empty list' );
};

# --- post-deploy: the sealed branch hands the keys to every node ------------------

subtest 'post-deploy hands the pre-deploy keys to the unseal addon when sealed' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';

	my $file = "$tmp/predeploy-sealed";
	write_file( $file, "KEYONE\nKEYTWO\nKEYTHREE" );
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = $file;
	local $ENV{GENESIS_DEPLOY_RC}          = 0;
	local $ENV{GENESIS_ENVIRONMENT}        = 'lab-openbao';

	my @safe_unseals;
	local *Genesis::Hook::PostDeploy::Openbao::run = sub {
		my $opts = ( ref( $_[0] ) eq 'HASH' ) ? shift : {};
		my $cmd  = join( ' ', @_ );
		push @safe_unseals, $cmd if $cmd =~ /safe .*unseal/;
		return ( '{"initialized": true, "sealed": true}', 2 ) if $cmd =~ /vault status -format=json/;
		return ( '', 1 );
	};
	local *Genesis::Hook::PostDeploy::Openbao::_ensure_target           = sub { };
	local *Genesis::Hook::PostDeploy::Openbao::_auto_init_if_needed     = sub { };
	local *Genesis::Hook::PostDeploy::Openbao::_setup_doomsday_approle  = sub { };
	my $instructions = 0;
	local *Genesis::Hook::PostDeploy::Openbao::_show_manual_instructions = sub { $instructions++ };

	my $handed;
	local *Genesis::Hook::PostDeploy::Openbao::_unseal_all_nodes = sub {
		my ( $self, $keys ) = @_;
		$handed = $keys;
		return 1;
	};

	my $self = bless {}, 'Genesis::Hook::PostDeploy::Openbao';
	$self->perform;

	is_deeply( $handed, [ 'KEYONE', 'KEYTWO', 'KEYTHREE' ], 'passes the pre-deploy keys to the per-node unseal' );
	is( scalar @safe_unseals, 0, 'no longer unseals only the safe target first' );
	is( $instructions, 0, 'shows no manual instructions once every node is unsealed' );
};

subtest '_unseal_all_nodes passes the keys into the addon' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';

	package MockKit { sub new { bless {}, shift } sub path { "$FindBin::Bin/../hooks/addon-unseal~u.pm" } }

	my %init_opts;
	local *Genesis::Hook::Addon::Openbao::Unseal::init = sub {
		my ( $class, %opts ) = @_;
		%init_opts = %opts;
		return bless {}, $class;
	};
	local *Genesis::Hook::Addon::Openbao::Unseal::perform = sub { return 1 };

	my $self = bless { kit => MockKit->new, env => 'env' }, 'Genesis::Hook::PostDeploy::Openbao';
	is( $self->_unseal_all_nodes( ['KEYONE'] ), 1, 'reports the addon result' );
	is_deeply( $init_opts{seal_keys}, ['KEYONE'], 'hands the keys to the addon' );
	is( $init_opts{allow_prompts}, 0, 'forbids prompts when the deploy is not interactive' );

	$self->{interactive} = 1;
	$self->_unseal_all_nodes();
	is_deeply( $init_opts{seal_keys}, [], 'hands an empty list when there are no keys' );
	is( $init_opts{allow_prompts}, 1, 'allows prompts when the deploy is interactive' );
};

subtest '_unseal_all_nodes reports failure when the addon dies or leaves nodes sealed' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::init = sub { bless {}, $_[0] };

	my $self = bless { kit => MockKit->new, env => 'env' }, 'Genesis::Hook::PostDeploy::Openbao';
	{
		local *Genesis::Hook::Addon::Openbao::Unseal::perform = sub { return 0 };
		is( $self->_unseal_all_nodes( ['KEYONE'] ), 0, 'returns 0 when nodes stay sealed' );
	}
	{
		local *Genesis::Hook::Addon::Openbao::Unseal::perform = sub { die "boom\n" };
		is( $self->_unseal_all_nodes( ['KEYONE'] ), 0, 'returns 0 when the addon dies' );
	}
};

# --- post-deploy: auto-init hands the in-memory shares to every node ---------------

package MockInitKit { sub new { bless {}, shift } sub path { "$FindBin::Bin/../hooks/$_[1]" =~ s{/hooks/hooks/}{/hooks/}r } }

sub drive_auto_init {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local $ENV{GENESIS_ENVIRONMENT} = 'lab-openbao';

	my @cmds;
	local *Genesis::Hook::PostDeploy::Openbao::run = sub {
		my $opts = ( ref( $_[0] ) eq 'HASH' ) ? shift : {};
		my $cmd  = join( ' ', @_ );
		push @cmds, $cmd;
		return ( "Initialized    false\nSealed    true", 1, "!! exit status 2\n" ) if $cmd =~ /vault status$/;
		return ( '', 1 );
	};

	my %init_opts;
	local *Genesis::Hook::Addon::Openbao::Init::init = sub {
		my ( $class, %opts ) = @_;
		%init_opts = %opts;
		return bless { %{ $o{init_state} // {} } }, $class;
	};
	local *Genesis::Hook::Addon::Openbao::Init::perform = sub { return $o{init_rc} // 1 };

	my ( $handed, $unseals ) = ( undef, 0 );
	local *Genesis::Hook::PostDeploy::Openbao::_unseal_all_nodes = sub { $unseals++; $handed = $_[1]; return 1 };

	my @messages;
	local *Genesis::Hook::PostDeploy::Openbao::info = sub {
		my $fmt = shift // '';
		push @messages, @_ ? sprintf( $fmt, @_ ) : $fmt;
	};

	my $self = bless { kit => MockInitKit->new, env => 'env', interactive => $o{interactive} }, 'Genesis::Hook::PostDeploy::Openbao';
	$self->_auto_init_if_needed;
	return { cmds => \@cmds, handed => $handed, unseals => $unseals, init_opts => \%init_opts, messages => \@messages };
}

subtest 'auto-init unseals every node with the shares init kept in memory' => sub {
	my $r = drive_auto_init( init_state => { seal_keys => [ 'SHAREONE', 'SHARETWO', 'SHARETHREE' ] } );
	is_deeply( $r->{handed}, [ 'SHAREONE', 'SHARETWO', 'SHARETHREE' ], 'hands the in-memory shares to the per-node unseal' );
	my @seal_reads = grep { m{^safe .*\b(exists|get)\b.*vault/seal} } @{ $r->{cmds} };
	is( scalar @seal_reads, 0, 'never asks the cluster for a seal path' );
	ok( !( grep {/\bsafe .*\bunseal\b/} @{ $r->{cmds} } ), 'never unseals only the safe target' );
};

subtest 'auto-init passes the deploy prompt setting to init' => sub {
	is( drive_auto_init()->{init_opts}{allow_prompts}, 0, 'forbids prompts when the deploy is not interactive' );
	is( drive_auto_init( interactive => 1 )->{init_opts}{allow_prompts}, 1, 'allows them when it is' );
};

subtest 'auto-init without in-memory shares says how to unseal' => sub {
	my $r = drive_auto_init( init_state => {} );
	is( $r->{unseals}, 0, 'unseals nothing' );
	ok( ( grep {/genesis lab-openbao do unseal/} @{ $r->{messages} } ), 'names genesis <env> do unseal' );
	ok( !( grep { m{vault/seal} } @{ $r->{cmds} } ), 'never asks the cluster for a seal path' );
};

subtest 'auto-init leaves a cluster that init already unsealed alone' => sub {
	my $r = drive_auto_init( init_state => { unsealed => 1 } );
	is( $r->{unseals}, 0, 'unseals nothing more' );
};

subtest 'auto-init reports a failed init without unsealing' => sub {
	my $r = drive_auto_init( init_rc => 0, init_state => { seal_keys => ['SHAREONE'] } );
	is( $r->{unseals}, 0, 'unseals nothing' );
	ok( ( grep {/initialization failed/i} @{ $r->{messages} } ), 'says init failed' );
};

# --- pre-deploy: falls back to the deploying vault backup ---------------------------

package MockService {
	sub new { my ( $c, %a ) = @_; bless { url => 'https://10.99.0.10:8200', %a }, $c }
	sub url  { $_[0]->{url} }
	sub name { 'mgmt-vault' }
	sub get  { my ( $self, $path ) = @_; push @{ $self->{reads} }, $path; return $self->{data} }
	sub has  { my ( $self, $path ) = @_; push @{ $self->{checks} }, $path; return $self->{handoff} && $path =~ m{vault/seal/handoff$} ? 1 : 0 }
	# The strict reader: undef when nothing is stored, and a die when the
	# read does not finish, as Service::Vault does.
	sub read_flattened_secret {
		my ( $self, $path ) = @_;
		if ( $path =~ m{vault/seal/handoff$} ) {
			push @{ $self->{checks} }, $path;
			die "safe exited 1: Error: permission denied\n" if $self->{deny_handoff};
			return $self->{handoff} ? { share1 => 'CIPHERTEXT' } : undef;
		}
		push @{ $self->{reads} }, $path;
		die "safe exited 1: !! Code: 403. Errors:\n* 1 error occurred:\n\t* permission denied\n" if $self->{deny};
		die "safe exited 1: dial tcp: connection refused\n" if $self->{fail};
		return ref( $self->{data} ) eq 'HASH' && %{ $self->{data} } ? $self->{data} : undef;
	}
}
package MockStore  { sub new { my ( $c, %a ) = @_; bless {%a}, $c } sub service { $_[0]->{service} } }
package MockPreEnv {
	sub new { my ( $c, %a ) = @_; bless {%a}, $c }
	sub name          { 'lab-openbao' }
	sub notify        { }
	sub secrets_base  { '/secret/lab/openbao/' }
	sub secrets_store { $_[0]->{store} }
	sub lookup {
		my ( $self, $key, $default ) = @_;
		return $self->{domain} if $key eq 'params.openbao_domain' && defined $self->{domain};
		return $self->{unseal_after} if $key eq 'genesis.unseal_vault_after_deploy' && exists $self->{unseal_after};
		return $self->{holders} if $key eq 'params.seal_holders' && $self->{holders};
		return $default;
	}
	sub exodus_lookup {
		my ( $self, $key, $default ) = @_;
		die "could not read exodus\n" if $self->{exodus_dies};
		return $self->{exodus} // $default;
	}
	sub manifest_lookup {
		my ( $self, $key, $default ) = @_;
		return $default unless $key eq 'instance_groups';
		return [ { name => 'openbao', networks => [ { name => 'openbao', static_ips => [ '10.0.20.5', '10.0.20.6', '10.0.20.7' ] } ] } ];
	}
}

package main;

subtest 'pre-deploy uses the deploying vault backup when the cluster has no target' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';

	my $file = "$tmp/predeploy-out";
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = $file;
	local *Service::Vault::find_by_target = sub { return () };

	my $service = MockService->new( data => { key2 => share('BACKUPTWO'), key1 => share('BACKUPONE'), root_token => 'NOTAKEY' } );
	my $env     = MockPreEnv->new( store => MockStore->new( service => $service ) );
	my $self    = bless { env => $env }, 'Genesis::Hook::PreDeploy::Openbao';

	$self->perform;

	is( read_file($file), join( "\n", share('BACKUPONE'), share('BACKUPTWO') ), 'writes the backup keys in key-number order' );
	is_deeply( $service->{reads}, ['/secret/lab/openbao/vault/seal/keys'], 'reads the backup under secrets_base' );
};

subtest 'pre-deploy never reads the cluster copy, even when it answers' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';

	package MockCluster {
		sub new { bless { url => 'https://10.0.20.5' }, shift }
		sub url { $_[0]->{url} }
		sub has { push @{ $_[0]{touched} }, $_[1]; 1 }
		sub get { push @{ $_[0]{touched} }, $_[1]; return { key1 => share('CLUSTERONE'), key2 => share('CLUSTERTWO') } }
	}

	my $file = "$tmp/predeploy-cluster";
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = $file;
	my $cluster = MockCluster->new;
	local *Service::Vault::find_by_target = sub { return ($cluster) };

	my $service = MockService->new( data => { key1 => share('BACKUPONE') } );
	my $env     = MockPreEnv->new( store => MockStore->new( service => $service ) );
	my $self    = bless { env => $env }, 'Genesis::Hook::PreDeploy::Openbao';

	$self->perform;

	ok( !$cluster->{touched}, 'never asks the cluster for anything' );
	is( read_file($file), share('BACKUPONE'), 'writes the deploying-vault backup' );
	is_deeply( $service->{reads}, ['/secret/lab/openbao/vault/seal/keys'], 'reads only the backup under secrets_base' );
};

subtest 'pre-deploy falls back when the cluster target exists but cannot answer' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';

	package SealedCluster {
		sub new { bless {}, shift }
		sub has { die "sealed\n" }
		sub get { die "sealed\n" }
	}

	my $file = "$tmp/predeploy-sealed-cluster";
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = $file;
	local *Service::Vault::find_by_target = sub { return ( SealedCluster->new ) };

	my $service = MockService->new( data => { key1 => share('BACKUPONE'), key2 => share('BACKUPTWO') } );
	my $env     = MockPreEnv->new( store => MockStore->new( service => $service ) );
	my $self    = bless { env => $env }, 'Genesis::Hook::PreDeploy::Openbao';

	$self->perform;

	is( read_file($file), join( "\n", share('BACKUPONE'), share('BACKUPTWO') ), 'writes the backup keys' );
};

subtest 'pre-deploy writes nothing and still succeeds when no source has keys' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';

	package EmptyCluster {
		sub new { bless {}, shift }
		sub has { 1 }
		sub get { {} }
	}

	my $file = "$tmp/predeploy-empty";
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = $file;
	local *Service::Vault::find_by_target = sub { return ( EmptyCluster->new ) };

	my $env  = MockPreEnv->new( store => MockStore->new( service => MockService->new( data => {} ) ) );
	my $self = bless { env => $env }, 'Genesis::Hook::PreDeploy::Openbao';

	is( $self->perform, 1, 'returns success so the deploy goes ahead' );
	ok( !-e $file, 'writes no key file' );
};

# --- pre-deploy: reads nothing when the deploying vault is this OpenBAO -----------------

sub predeploy_against {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	my $file = "$tmp/predeploy-self-$o{label}";
	unlink $file;
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = $file;
	my @targets = map { MockService->new( url => $_ ) } @{ $o{targets} // [] };
	local *Service::Vault::find_by_target = sub { return @targets };
	my $service = MockService->new( url => $o{url}, data => { key1 => share('INCLUSTERONE'), key2 => share('INCLUSTERTWO') } );
	my $env     = MockPreEnv->new( store => MockStore->new( service => $service ), domain => $o{domain} );
	my $self    = bless { env => $env }, 'Genesis::Hook::PreDeploy::Openbao';
	my $rc      = $self->perform;
	return { rc => $rc, file => $file, reads => $service->{reads} };
}

for my $case (
	[ 'static-ip',   url => 'https://10.0.20.6:443' ],
	[ 'dns-name',    url => 'https://vault.mgmt.example:443' ],
	[ 'domain',      url => 'https://10.0.20.200/', domain => '10.0.20.200' ],
	[ 'unresolved',  url => 'https://OpenBao.Lab.Example/', domain => 'openbao.lab.example' ],
) {
	my ( $label, %o ) = @$case;
	subtest "pre-deploy reads nothing when the deploying vault is this OpenBAO ($label)" => sub {
		my $r = predeploy_against( label => $label, %o );
		ok( !$r->{reads}, 'never reads the deploying vault, which is this cluster' );
		ok( !-e $r->{file}, 'writes no key file' );
		is( $r->{rc}, 1, 'returns success so the deploy goes ahead' );
	};
}

subtest 'pre-deploy still reads a deploying vault at another address' => sub {
	my $r = predeploy_against( label => 'other', url => 'https://10.0.20.50', targets => ['https://10.0.20.5'], domain => 'openbao.lab.example' );
	is( read_file( $r->{file} ), join( "\n", share('INCLUSTERONE'), share('INCLUSTERTWO') ), 'writes the backup keys' );
};

subtest 'pre-deploy reads the deploying vault even when the env-name target points at it' => sub {
	my $r = predeploy_against( label => 'env-target', url => 'https://10.0.20.50', targets => ['https://10.0.20.50'] );
	is( read_file( $r->{file} ), join( "\n", share('INCLUSTERONE'), share('INCLUSTERTWO') ), 'a stale env-name target does not hide the backup' );
};

subtest 'pre-deploy reads nothing from a load balancer in front of this cluster' => sub {
	no warnings 'redefine';
	local *Genesis::Hook::PreDeploy::Openbao::run = sub {
		my $opts = ref( $_[0] ) eq 'HASH' ? shift : {};
		return ( '{"cluster_id":"cluster-a","initialized":true,"sealed":false}', 0, '' )
			if $_[-1] =~ m{^https://(10\.0\.20\.50|10\.0\.20\.7)/v1/sys/health$};
		return ( '', 7, '' );
	};
	my $r = predeploy_against( label => 'lb', url => 'https://10.0.20.50' );
	ok( !$r->{reads}, 'never reads a vault with this cluster\'s cluster_id' );
	is( $r->{rc}, 0, 'refuses, because Genesis core will not unseal a cluster it reaches through another address' );
};

# --- pre-deploy: refuses to deploy an initialized cluster with no outside copy -----------

# predeploy_cluster - run pre-deploy against nodes that answer sys/health
#   health   { ip => answer } for the static IPs, the rest do not answer
#   url      the deploying vault, default somewhere else
#   data     what it holds at vault/seal/keys, default nothing
#   handoff  whether it holds a handoff record
#   service  a deploying vault to use in place of the MockService
#   env      the class of the environment, default MockPreEnv
#   exodus_vault  the vault a RealExodusEnv reads its exodus record from
#   target_vault  a vault to use as the env-name safe target
#   holders  params.seal_holders, which makes this holder mode
sub predeploy_cluster {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	my $file = "$tmp/predeploy-c1-$o{label}";
	unlink $file;
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = $file;
	# target is the safe target named after the environment: its URL, what
	# it holds at secret/vault/seal/keys, and how a read of that goes.
	my @targets = $o{target_vault} ? ( $o{target_vault} ) : $o{target} ? ( MockService->new( %{ $o{target} } ) ) : ();
	local *Service::Vault::find_by_target = sub { return @targets };
	my %health = %{ $o{health} // {} };
	# sys/seal-status answers on every initialized node, with the threshold
	# the test names, unless the test says no node gives one.
	my $t = $o{threshold} // 3;
	local *Genesis::Hook::PreDeploy::Openbao::run = sub {
		my $opts = ref( $_[0] ) eq 'HASH' ? shift : {};
		return ( $health{$1}, 0, '' ) if $_[-1] =~ m{^https://([\d.]+)/v1/sys/health$} && defined $health{$1};
		if ( $_[-1] =~ m{^https://([\d.]+)/v1/sys/seal-status$} && defined $health{$1} && $t ne 'none' ) {
			my $h = JSON::PP::decode_json( $health{$1} );
			return ( JSON::PP::encode_json( { %$h, t => $t, n => 5 } ), 0, '' ) if $h->{initialized};
		}
		return ( '', 7, '' );
	};
	my @messages;
	local *Genesis::Hook::PreDeploy::Openbao::info = sub {
		my $fmt = shift // '';
		push @messages, @_ ? sprintf( $fmt, @_ ) : $fmt;
	};
	my $service = $o{service} // MockService->new( url => $o{url} // 'https://10.99.0.10:8200', data => $o{data} // {}, handoff => $o{handoff},
		map { ( $_ => $o{$_} ) } grep { exists $o{$_} } qw/deny deny_handoff fail/ );
	my $env     = ( $o{env} // 'MockPreEnv' )->new(
		store  => MockStore->new( service => $service ),
		domain => $o{domain},
		exodus => $o{exodus},
		exodus_dies => $o{exodus_dies},
		exodus_vault => $o{exodus_vault},
		holders => $o{holders},
		( exists $o{unseal_after} ? ( unseal_after => $o{unseal_after} ) : () ),
	);
	my $self    = bless { env => $env }, 'Genesis::Hook::PreDeploy::Openbao';
	my $rc      = $self->perform;
	return { rc => $rc, file => $file, reads => $service->{reads}, text => join( "\n", @messages ),
		target_reads => @targets ? $targets[0]{reads} : undef };
}

my $OPEN   = '{"initialized":true,"sealed":false,"standby":false,"cluster_id":"cluster-a"}';
my $SEALED = '{"initialized":true,"sealed":true,"standby":true}';
my $FRESH  = '{"initialized":false,"sealed":true,"standby":true}';

# The safe target named after the environment, pointed at a node of this
# cluster, and holding the copy that kit 1.2 and earlier kept there.
my $IN_CLUSTER = { url => 'https://10.0.20.5', data => { key1 => share('INCLUSTERONE'), key2 => share('INCLUSTERTWO'), key3 => share('INCLUSTERTHREE') } };

subtest 'pre-deploy refuses an initialized cluster with no outside copy' => sub {
	my $r = predeploy_cluster( label => 'refuse', health => { '10.0.20.5' => $OPEN }, target => $IN_CLUSTER );
	is( $r->{rc}, 0, 'refuses, so the deploy stops before BOSH' );
	ok( !-e $r->{file}, 'writes no key file' );
	like( $r->{text}, qr/Refusing to deploy/, 'says it refuses' );
	like( $r->{text}, qr{secret/lab/openbao/vault/seal/keys}, 'names the missing outside copy' );
	like( $r->{text}, qr{secret/lab/openbao/vault/seal/handoff}, 'names the missing handoff record' );
	my $copy = join( "\n",
		'      src=lab-openbao dst=mgmt-vault',
		'      base=secret/lab/openbao/',
		'      for k in $(safe -T "$src" get --keys secret/vault/seal/keys); do',
		'        safe -T "$src" get "secret/vault/seal/keys:$k" | tr -d \'\\n\' | \\',
		'          safe -T "$dst" set "${base}vault/seal/keys" "$k@-"',
		'      done' );
	ok( index( $r->{text}, $copy ) >= 0, 'names the exact safe command that copies the in-cluster shares out' ) or diag $r->{text};
	like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes/, 'names the override' );
	ok( !( grep { index( $r->{text}, $_ ) >= 0 } map { share($_) } qw/INCLUSTERONE INCLUSTERTWO INCLUSTERTHREE/ ), 'never prints a share' );
	# Genesis rewraps prose to the terminal, but it keeps the lines of the
	# command block as they are, so those lines are what a paste breaks on.
	my @block = grep { /^ {6}\S/ } split /\n/, $r->{text};
	ok( @block >= 3, 'prints the command as several lines' );
	is_deeply( [ grep { length($_) > 78 } @block ], [], 'no line of the command is wider than 78 columns, so a paste survives a terminal' );
	ok( !( grep { /\bset\b.*\S{40,}/ && !m{secret/} } split /\n/, $r->{text} ), 'echoes no value' );
};

subtest 'pre-deploy tells a sealed cluster to unseal before the copy' => sub {
	my $r = predeploy_cluster( label => 'sealed', health => { '10.0.20.5' => $SEALED, '10.0.20.6' => $SEALED }, target => $IN_CLUSTER );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr/genesis lab-openbao do unseal/, 'names the unseal step first' );
	unlike( $r->{text}, qr/get --keys/, 'gives no copy command it could not check' );
	ok( !$r->{target_reads}, 'reads nothing through the safe target' );
};

subtest 'pre-deploy gives no copy command when the safe target is another vault' => sub {
	my $other = '{"initialized":true,"sealed":false,"standby":false,"cluster_id":"cluster-b"}';
	my $r = predeploy_cluster( label => 'target-elsewhere', health => { '10.0.20.5' => $OPEN, '10.0.20.50' => $other },
		target => { url => 'https://10.0.20.50', data => { key1 => share('OTHERONE'), key2 => share('OTHERTWO'), key3 => share('OTHERTHREE') } } );
	is( $r->{rc}, 0, 'refuses' );
	unlike( $r->{text}, qr/get --keys/, 'gives no copy command that would copy another vault\'s keys' );
	like( $r->{text}, qr/does not reach this cluster/, 'says the target is elsewhere' );
	like( $r->{text}, qr/genesis lab-openbao do target/, 'names the command that points it at a node' );
	ok( !$r->{target_reads}, 'reads nothing through it' );
};

subtest 'pre-deploy gives no copy command without a safe target' => sub {
	my $r = predeploy_cluster( label => 'no-target', health => { '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 0, 'refuses' );
	unlike( $r->{text}, qr/get --keys/, 'gives no copy command' );
	like( $r->{text}, qr/genesis lab-openbao do target/, 'names the command that makes the target' );
};

subtest 'pre-deploy says when the cluster holds nothing to copy' => sub {
	my $r = predeploy_cluster( label => 'nothing', health => { '10.0.20.5' => $OPEN }, target => { url => 'https://10.0.20.5', data => {} } );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr/nothing to copy/, 'says there is nothing to copy' );
	unlike( $r->{text}, qr/get --keys/, 'gives no copy command' );
	like( $r->{text}, qr{safe -T mgmt-vault set secret/lab/openbao/vault/seal/keys key1}, 'says how to write the shares init printed' );
};

subtest 'pre-deploy says when the cluster copy could not be read' => sub {
	my $r = predeploy_cluster( label => 'target-denied', health => { '10.0.20.5' => $OPEN }, target => { %$IN_CLUSTER, deny => 1 } );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr{could not read secret/vault/seal/keys through}, 'says the read failed' );
	unlike( $r->{text}, qr/get --keys/, 'gives no copy command' );
};

subtest 'pre-deploy reads nothing through the safe target when the override is set' => sub {
	local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
	my $r = predeploy_cluster( label => 'override-target', health => { '10.0.20.5' => $OPEN }, target => $IN_CLUSTER );
	is( $r->{rc}, 1, 'goes ahead' );
	ok( !$r->{target_reads}, 'reads nothing through the safe target' );
};

my $HOLDERS = [ { name => 'alice' } ];

subtest 'pre-deploy deploys an initialized cluster with a handoff record in holder mode' => sub {
	my $r = predeploy_cluster( label => 'handoff', health => { '10.0.20.5' => $OPEN }, handoff => 1, holders => $HOLDERS );
	is( $r->{rc}, 1, 'goes ahead' );
	like( $r->{text}, qr/holders unseal this cluster after deployment/, 'says the holders unseal it' );
};

# Outside holder mode nothing unseals a cluster whose shares only holders
# keep, so pre-deploy stops before BOSH restarts and seals it.
subtest 'pre-deploy refuses an initialized cluster with only a handoff record outside holder mode' => sub {
	for my $case ( [ open => $OPEN ], [ sealed => $SEALED ] ) {
		my ( $label, $health ) = @$case;
		my $r = predeploy_cluster( label => "handoff-only-$label", health => { '10.0.20.5' => $health }, handoff => 1 );
		is( $r->{rc}, 0, "refuses, so the deploy stops before BOSH ($label)" );
		ok( !-e $r->{file}, "writes no key file ($label)" );
		like( $r->{text}, qr/Refusing to deploy/, "says it refuses ($label)" );
		like( $r->{text}, qr{only a handoff record at /secret/lab/openbao/vault/seal/handoff}, "names the record ($label)" );
		like( $r->{text}, qr/params\.seal_holders is not set/, "says holder mode is off ($label)" );
		like( $r->{text}, qr/so nothing would unseal it, and a deploy would leave every node sealed/, "says what a deploy would do ($label)" );
		unlike( $r->{text}, qr/nothing unseals the cluster after deployment/, "promises nothing after a deploy it refuses ($label)" );
		like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes/, "names the override ($label)" );
	}
	local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
	my $r = predeploy_cluster( label => 'handoff-only-override', health => { '10.0.20.5' => $OPEN }, handoff => 1 );
	is( $r->{rc}, 1, 'goes ahead when the override is set' );
};

subtest 'pre-deploy deploys a fresh cluster with only a handoff record outside holder mode' => sub {
	my $r = predeploy_cluster( label => 'handoff-only-fresh', health => { '10.0.20.5' => $FRESH }, handoff => 1 );
	is( $r->{rc}, 1, 'goes ahead, since a fresh cluster has nothing to seal' );
	unlike( $r->{text}, qr/Refusing/, 'does not refuse' );
};

subtest 'pre-deploy deploys a cluster that is not initialized or not there yet' => sub {
	is( predeploy_cluster( label => 'fresh', health => { '10.0.20.5' => $FRESH } )->{rc}, 1, 'an uninitialized node' );
	is( predeploy_cluster( label => 'first' )->{rc}, 1, 'no node answers, as on a first deploy' );
};

subtest 'pre-deploy deploys when the override is set' => sub {
	local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
	my $r = predeploy_cluster( label => 'override', health => { '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 1, 'goes ahead' );
	like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY/, 'says why' );
};

subtest 'pre-deploy refuses when it cannot tell where the deploying vault is' => sub {
	my $r = predeploy_cluster( label => 'unknown', url => 'https://vault.nowhere.invalid', health => { '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 0, 'refuses, which is the safe side for a deploy' );
	ok( !$r->{reads}, 'reads nothing' );
	like( $r->{text}, qr/cannot tell whether the deploying vault is this OpenBAO/, 'says why' );
};

# Genesis core unseals every node of its own secrets vault after a deploy
# only from commit 3881533f on, which added
# Genesis::Env::_unseal_secrets_vault_cluster. Older builds, such as the
# 3.2.0 release candidate tags, lack it and unseal one node, which leaves
# the rest of a restarted cluster sealed. without_every_node runs a test
# with that method hidden, so a newer library reaches the same path they do.
require Genesis::Env;
my $UNSEALS_EVERY_NODE = Genesis::Env->can('_unseal_secrets_vault_cluster') ? 1 : 0;
sub without_every_node {
	my ($code) = @_;
	no warnings 'redefine', 'once';
	local *Genesis::Env::_unseal_secrets_vault_cluster;
	return $code->();
}

subtest 'pre-deploy leaves a self-hosted cluster to a Genesis that unseals every node' => sub {
	plan skip_all => 'this Genesis library does not unseal every node' unless $UNSEALS_EVERY_NODE;
	my $r = predeploy_cluster( label => 'self', url => 'https://10.0.20.5', health => { '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 1, 'goes ahead' );
	ok( !$r->{reads}, 'reads nothing from this cluster' );
	like( $r->{text}, qr/Genesis core reads its unseal keys/, 'says Genesis unseals a vault that holds its own secrets' );
};

subtest 'pre-deploy refuses a self-hosted cluster when Genesis unseals only one node' => sub {
	my $r = without_every_node( sub { predeploy_cluster( label => 'self-one', url => 'https://10.0.20.5', health => { '10.0.20.5' => $OPEN } ) } );
	is( $r->{rc}, 0, 'refuses, so the deploy stops before BOSH' );
	ok( !$r->{reads}, 'reads nothing from this cluster' );
	unlike( $r->{text}, qr/Genesis core reads its unseal keys/, 'never leaves the unseal to Genesis' );
	like( $r->{text}, qr/may reach only one node/, 'says why' );
	like( $r->{text}, qr/3881533f/, 'names the Genesis change that unseals every node' );
	like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes/, 'names the override' );
};

subtest 'pre-deploy refuses a self-hosted cluster on Genesis 3.2.0' => sub {
	plan skip_all => 'this Genesis library unseals every node' if $UNSEALS_EVERY_NODE;
	my $r = predeploy_cluster( label => 'self-320', url => 'https://10.0.20.5', health => { '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr/may reach only one node/, 'says why' );
};

subtest 'pre-deploy deploys a self-hosted cluster when Genesis unseals only one node and the override is set' => sub {
	local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
	my $r = without_every_node( sub { predeploy_cluster( label => 'self-one-override', url => 'https://10.0.20.5', health => { '10.0.20.5' => $OPEN } ) } );
	is( $r->{rc}, 1, 'goes ahead' );
	like( $r->{text}, qr/unseal keys must be entered by hand/, 'says the keys are entered by hand' );
};

subtest 'pre-deploy deploys a fresh self-hosted cluster when Genesis unseals only one node' => sub {
	my $r = without_every_node( sub { predeploy_cluster( label => 'self-one-fresh', url => 'https://10.0.20.5',
		health => { '10.0.20.5' => $FRESH, '10.0.20.6' => $FRESH, '10.0.20.7' => $FRESH } ) } );
	is( $r->{rc}, 1, 'goes ahead, because there are no shares to keep yet' );
	ok( !$r->{reads}, 'reads nothing' );
};

subtest 'pre-deploy refuses a silent self-hosted cluster when Genesis unseals only one node' => sub {
	my $r = without_every_node( sub { predeploy_cluster( label => 'self-one-silent', url => 'https://10.0.20.5', exodus => { dns => 'openbao.bosh' } ) } );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr/no node of this cluster answered/, 'says why' );
};

# Genesis core unseals a vault after its deploy only when one of the kit's
# static IPs is an address of the deploying vault, and only while
# genesis.unseal_vault_after_deploy is not false. Any other proof that the
# deploying vault is this cluster leaves nothing to unseal the restarted
# nodes, so pre-deploy refuses.

subtest 'pre-deploy refuses a cluster that only its cluster_id ties to the deploying vault' => sub {
	my $r = predeploy_cluster( label => 'self-id', url => 'https://10.0.20.50',
		health => { '10.0.20.50' => $OPEN, '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 0, 'refuses, so the deploy stops before BOSH' );
	ok( !$r->{reads}, 'reads nothing from this cluster' );
	ok( !-e $r->{file}, 'writes no key file' );
	like( $r->{text}, qr/Refusing to deploy/, 'says it refuses' );
	like( $r->{text}, qr/Genesis will not unseal it/, 'says Genesis will not unseal it' );
	like( $r->{text}, qr/static IP/, 'names the static IP rule Genesis applies' );
	like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes/, 'names the override' );
};

subtest 'pre-deploy refuses a cluster that only openbao_domain ties to the deploying vault' => sub {
	local $DNS{'vault.vip.example'} = ['10.0.20.200'];
	my $r = predeploy_cluster( label => 'self-domain', url => 'https://vault.vip.example', domain => 'vault.vip.example',
		health => { '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 0, 'refuses' );
	ok( !$r->{reads}, 'reads nothing from this cluster' );
	like( $r->{text}, qr/Genesis will not unseal it/, 'says Genesis will not unseal it' );
};

subtest 'pre-deploy refuses a cluster that only the openbao.bosh default ties to the deploying vault' => sub {
	local $DNS{'openbao.bosh'} = ['10.0.20.200'];
	my $r = predeploy_cluster( label => 'self-default', url => 'https://openbao.bosh', health => { '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 0, 'refuses' );
	ok( !$r->{reads}, 'reads nothing from this cluster' );
};

subtest 'pre-deploy refuses a static IP match when genesis.unseal_vault_after_deploy is false' => sub {
	my $r = predeploy_cluster( label => 'self-off', url => 'https://10.0.20.5', unseal_after => 0,
		health => { '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 0, 'refuses' );
	ok( !$r->{reads}, 'reads nothing from this cluster' );
	like( $r->{text}, qr/genesis\.unseal_vault_after_deploy/, 'names the setting' );
	unlike( $r->{text}, qr/static IP as its address/, 'never asks for a static IP, which cannot help while the setting is false' );
	like( $r->{text}, qr/Remove that setting, or set it to true/, 'says how to change the setting' );
	like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes/, 'names the override' );
};

subtest 'pre-deploy deploys a self-hosted cluster that is not initialized yet' => sub {
	local $DNS{'openbao.bosh'} = ['10.0.20.200'];
	my $r = predeploy_cluster( label => 'self-fresh', url => 'https://openbao.bosh',
		health => { '10.0.20.5' => $FRESH, '10.0.20.6' => $FRESH, '10.0.20.7' => $FRESH } );
	is( $r->{rc}, 1, 'goes ahead, because there are no shares to keep yet' );
	ok( !$r->{reads}, 'reads nothing' );
};

subtest 'pre-deploy deploys a cluster_id match when the override is set' => sub {
	local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
	my $r = predeploy_cluster( label => 'self-override', url => 'https://10.0.20.50',
		health => { '10.0.20.50' => $OPEN, '10.0.20.5' => $OPEN } );
	is( $r->{rc}, 1, 'goes ahead' );
	ok( !$r->{reads}, 'still reads nothing from this cluster' );
	like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY/, 'says why' );
};

# --- pre-deploy: a cluster that does not answer is not a fresh one ----------------

my $DEPLOYED = { dns => 'openbao.bosh' };

subtest 'pre-deploy refuses a deployed environment when no node answers' => sub {
	my $r = predeploy_cluster( label => 'silent', exodus => $DEPLOYED, data => { key1 => share('A'), key2 => share('B'), key3 => share('C') } );
	is( $r->{rc}, 0, 'refuses, because silence after a deploy is no sign of a fresh cluster' );
	ok( !-e $r->{file}, 'writes no key file' );
	like( $r->{text}, qr/Refusing to deploy/, 'says it refuses' );
	like( $r->{text}, qr/no node of this cluster answered/, 'says why' );
	like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes/, 'names the override' );
	like( $r->{text}, qr/BOSH reattaches the persistent disks/, 'says recreated VMs get their old disks back' );
	unlike( $r->{text}, qr/VMs are gone and this deploy creates them anew/, 'never says lost VMs leave nothing to keep' );
};

subtest 'pre-deploy refuses a deployed environment when a silent node may be initialized' => sub {
	my $r = predeploy_cluster( label => 'part-silent', exodus => $DEPLOYED, health => { '10.0.20.5' => $FRESH } );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr/did not answer/, 'says a node did not answer' );
};

subtest 'pre-deploy counts an unreadable exodus record as a deployed environment' => sub {
	is( predeploy_cluster( label => 'exodus-dies', exodus_dies => 1 )->{rc}, 0, 'refuses' );
};

subtest 'pre-deploy deploys a silent cluster when the override is set' => sub {
	local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
	is( predeploy_cluster( label => 'silent-override', exodus => $DEPLOYED )->{rc}, 1, 'goes ahead' );
};

subtest 'pre-deploy deploys a deployed environment whose nodes all answer uninitialized' => sub {
	my $r = predeploy_cluster( label => 'all-fresh', exodus => $DEPLOYED,
		health => { '10.0.20.5' => $FRESH, '10.0.20.6' => $FRESH, '10.0.20.7' => $FRESH } );
	is( $r->{rc}, 1, 'goes ahead, because every node says there are no shares yet' );
};

subtest 'pre-deploy reads nothing through a load balancer to a cluster whose nodes are silent' => sub {
	my %o = ( url => 'https://10.0.20.50', health => { '10.0.20.50' => $OPEN },
		data => { key1 => share('INCLUSTER1'), key2 => share('INCLUSTER2'), key3 => share('INCLUSTER3') } );
	my $r = predeploy_cluster( label => 'lb-silent', %o );
	ok( !$r->{reads}, 'never reads a vault that may be this cluster' );
	ok( !-e $r->{file}, 'hands on no keys' );

	$r = predeploy_cluster( label => 'lb-silent-deployed', exodus => $DEPLOYED, %o );
	is( $r->{rc}, 0, 'refuses once the environment has been deployed' );
	ok( !$r->{reads}, 'still reads nothing' );
};

# --- pre-deploy: the outside copy must reach the cluster's threshold ------------

subtest 'pre-deploy refuses an outside copy with fewer keys than the threshold' => sub {
	my $r = predeploy_cluster( label => 'short', health => { '10.0.20.5' => $OPEN }, data => { key1 => share('ONLYONEKEY') } );
	is( $r->{rc}, 0, 'refuses, because one key cannot reach a threshold of 3' );
	ok( !-e $r->{file}, 'writes no key file' );
	like( $r->{text}, qr/needs 3 unseal keys/, 'names the threshold' );
	like( $r->{text}, qr/holds only 1 usable/, 'names how many it found' );
	like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes/, 'names the override' );
};

subtest 'pre-deploy does not count an empty or malformed key' => sub {
	my $r = predeploy_cluster( label => 'empty-key', health => { '10.0.20.5' => $OPEN },
		data => { key1 => share('KEYONE'), key2 => '', key3 => 'not a key!' } );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr/key2, key3/, 'names the keys it could not use' );
};

subtest 'pre-deploy counts a key copied twice once' => sub {
	my $r = predeploy_cluster( label => 'dup-key', health => { '10.0.20.5' => $OPEN },
		data => { key1 => share('KEYONE'), key2 => share('KEYONE'), key3 => share('KEYTWO') } );
	is( $r->{rc}, 0, 'refuses, because two distinct keys cannot reach a threshold of 3' );
	require MIME::Base64;
	my $b64 = share_b64('KEYONE');
	$r = predeploy_cluster( label => 'dup-encoded', health => { '10.0.20.5' => $OPEN },
		data => { key1 => share('KEYONE'), key2 => $b64, key3 => share('KEYTWO') } );
	is( $r->{rc}, 0, 'refuses, because one share in hex and again in base64 is one key' );
};

subtest 'pre-deploy refuses when no node gives the threshold' => sub {
	my $r = predeploy_cluster( label => 'no-threshold', threshold => 'none', health => { '10.0.20.5' => $OPEN },
		data => { key1 => share('KEYONE'), key2 => share('KEYTWO'), key3 => share('KEYTHREE') } );
	is( $r->{rc}, 0, 'refuses' );
	ok( !-e $r->{file}, 'writes no key file' );
	like( $r->{text}, qr/threshold/, 'says it could not read the threshold' );
};

subtest 'pre-deploy hands on an outside copy that reaches the threshold' => sub {
	my $r = predeploy_cluster( label => 'enough', threshold => 3, health => { '10.0.20.5' => $OPEN },
		data => { key1 => share('KEYONE'), key2 => ' ' . share('KEYTWO') . ' ', key3 => '', key4 => share('KEYTHREE'), key5 => share('KEYONE') } );
	is( $r->{rc}, 1, 'goes ahead' );
	is( read_file( $r->{file} ), join( "\n", share('KEYONE'), share('KEYTWO'), share('KEYTHREE') ), 'writes each usable key once, trimmed, in key order' );
	like( $r->{text}, qr/key3/, 'still names the key it could not use' );
};

subtest 'pre-deploy deploys a short copy when the override is set' => sub {
	local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
	my $r = predeploy_cluster( label => 'short-override', health => { '10.0.20.5' => $OPEN }, data => { key1 => share('ONLYONEKEY') } );
	is( $r->{rc}, 1, 'goes ahead' );
};

subtest 'pre-deploy counts only values that are shares as OpenBao makes them' => sub {
	my $r = predeploy_cluster( label => 'junk-key', health => { '10.0.20.5' => $OPEN },
		data => { key1 => share('KEYONE'), key2 => share('KEYTWO'), key3 => 'true' } );
	is( $r->{rc}, 0, 'refuses, because two shares and a stray word cannot reach a threshold of 3' );
	ok( !-e $r->{file}, 'writes no key file' );
	like( $r->{text}, qr/key3 at/, 'names the value it could not use' );
	like( $r->{text}, qr/holds only 2 usable/, 'counts only the two shares' );
};

subtest 'seal_key_report takes shares of the lengths OpenBao makes, in hex or base64' => sub {
	require MIME::Base64;
	my $key32 = pack( 'H*', 'ab' x 32 );
	my %data = (
		key1  => share('ONE'),                                     # 33 bytes in hex
		key2  => share_b64('TWO'),                                 # 33 bytes in base64
		key3  => 'cd' x 32,                                        # a single-share key, 32 bytes in hex
		key4  => MIME::Base64::encode_base64( $key32, '' ),        # the same in base64
		key5  => 'x',
		key6  => 'true',
		key7  => share('SEVEN') . '0',                             # 67 hex digits
		key8  => substr( share('EIGHT'), 0, 64 ) . 'zz',
		key9  => MIME::Base64::encode_base64( 'sixteen byte key', '' ),
		key10 => substr( share_b64('TEN'), 0, 43 ) . '!',
		key11 => 'ab' x 34,                                        # 34 bytes in hex
		key12 => MIME::Base64::encode_base64( 'c' x 34, '' ),      # 34 bytes in base64
	);
	my $r = Genesis::Hook::_seal_custody::Openbao::seal_key_report( \%data );
	is( scalar @{ $r->{keys} }, 4, 'keeps the four shares' );
	is_deeply( $r->{bad}, [qw/key5 key6 key7 key8 key9 key10 key11 key12/], 'names every other value as unusable' );
	is( scalar( Genesis::Hook::_seal_custody::Openbao::unmatched_keys( \%data, {} ) ), 4,
		'compares only the shares with another copy' );

	# Forty-four hex letters also make a base64 share of 33 bytes, and that
	# value compares as base64, never as hex.
	my $b64 = 'deadbeef' x 5 . 'cafe';
	my $hex = unpack( 'H*', MIME::Base64::decode_base64($b64) );
	is( length($hex), 66, 'the hex-letter value decodes to a share' );
	$r = Genesis::Hook::_seal_custody::Openbao::seal_key_report( { key1 => $hex, key2 => $b64 } );
	is( scalar @{ $r->{keys} }, 1, 'counts one share given in hex and in hex-letter base64 once' );
	is( scalar( Genesis::Hook::_seal_custody::Openbao::unmatched_keys( { key1 => $b64 },
		Genesis::Hook::_seal_custody::Openbao::share_digests( { key1 => $hex } ) ) ), 0,
		'and matches the hex copy of it' );
	$r = Genesis::Hook::_seal_custody::Openbao::seal_key_report( { key1 => MIME::Base64::encode_base64( 'd' x 31, '' ) } );
	is_deeply( $r->{bad}, ['key1'], 'refuses base64 of 31 bytes' );
};

# --- pre-deploy: a read that fails is not a copy that is missing -----------------

subtest 'pre-deploy says when the read of the outside copy was denied' => sub {
	my $r = predeploy_cluster( label => 'denied', health => { '10.0.20.5' => $OPEN }, deny => 1 );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr{could not read /?secret/lab/openbao/vault/seal/keys}, 'says it could not read the copy' );
	like( $r->{text}, qr/denied/, 'says the read was denied' );
	unlike( $r->{text}, qr/holds neither/, 'never says the copy is missing' );
	unlike( $r->{text}, qr/get --keys/, 'never asks for a copy that may already be there' );
	unlike( $r->{text}, qr/403|Errors/, 'never echoes what safe said' );
};

subtest 'pre-deploy says when the read of the outside copy failed' => sub {
	my $r = predeploy_cluster( label => 'read-failed', health => { '10.0.20.5' => $OPEN }, fail => 1 );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr/could not read/, 'says it could not read the copy' );
	unlike( $r->{text}, qr/holds neither/, 'never says the copy is missing' );
};

subtest 'pre-deploy says when the read of the handoff record was denied' => sub {
	my $r = predeploy_cluster( label => 'handoff-denied', health => { '10.0.20.5' => $OPEN }, deny_handoff => 1 );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr{could not read /?secret/lab/openbao/vault/seal/handoff}, 'names the handoff record' );
	unlike( $r->{text}, qr/holds neither/, 'never says the record is missing' );
};

subtest 'pre-deploy deploys a fresh cluster even when the read fails' => sub {
	is( predeploy_cluster( label => 'denied-fresh', deny => 1 )->{rc}, 1, 'there are no shares to keep yet' );
};

# --- pre-deploy: reads through the real Service::Vault of this Genesis -----------

# Genesis 3.2.0 has no read_flattened_secret, and its get answers {} both
# for nothing stored and for a read that failed. These tests run the
# Service::Vault of the Genesis library under test against a fake safe, so
# they reach whichever read that library has. OldGenesisVault hides
# read_flattened_secret from can(), which is how the kit tells the builds
# apart, so a newer library also runs the 3.2.0 path.
package OldGenesisVault {
	our @ISA = ('Service::Vault');
	sub can { my ( $self, $m ) = @_; return undef if $m eq 'read_flattened_secret'; return $self->SUPER::can($m) }
}

my @VAULT_KINDS = (
	[ 'this Genesis' => 'Service::Vault' ],
	[ 'Genesis without read_flattened_secret' => 'OldGenesisVault' ],
);
my $KEYS    = 'secret/lab/openbao/vault/seal/keys';
my $HANDOFF = 'secret/lab/openbao/vault/seal/handoff';
my $THREE   = { data => { key1 => share('REALONE'), key2 => share('REALTWO'), key3 => share('REALTHREE') } };

sub real_vault {
	my ( $class, %paths ) = @_;
	FakeSafe::start(%paths);
	return bless { url => 'https://10.99.0.10:8200', name => 'mgmt-vault' }, $class;
}

for my $kind (@VAULT_KINDS) {
	my ( $what, $class ) = @$kind;

	subtest "read_secret tells a denied or failed read from a missing secret ($what)" => sub {
		my $v = real_vault( $class, $KEYS => $THREE, 'secret/denied' => 'denied', 'secret/failed' => 'failed' );
		my ( $data, $failed ) = Genesis::Hook::_seal_custody::Openbao::read_secret( $v, $KEYS );
		is( ref($data) && scalar( keys %$data ), 3, 'reads a secret that is there' );
		is( $failed, undef, 'with no failure' );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::read_secret( $v, 'secret/nothing' ) ], [ undef, undef ], 'answers undef for nothing stored' );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::read_secret( $v, 'secret/denied' ) ], [ undef, 'denied' ], 'says a refused read was denied' );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::read_secret( $v, 'secret/failed' ) ], [ undef, 'failed' ], 'says an unanswered read failed' );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::secret_exists( $v, $KEYS ) ], [ 1, undef ], 'secret_exists finds the secret' );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::secret_exists( $v, 'secret/nothing' ) ], [ 0, undef ], 'secret_exists finds nothing' );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::secret_exists( $v, 'secret/denied' ) ], [ undef, 'denied' ], 'secret_exists says denied' );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::secret_exists( $v, 'secret/failed' ) ], [ undef, 'failed' ], 'secret_exists says failed' );
		FakeSafe::stop();
	};

	subtest "read_secret reads a path that holds a colon ($what)" => sub {
		my $odd = 'secret/lab/open:bao/vault/seal/keys';
		my $v   = real_vault( $class, $odd => $THREE );
		my ( $data, $failed ) = Genesis::Hook::_seal_custody::Openbao::read_secret( $v, $odd );
		is( ref($data) && scalar( keys %$data ), 3, 'reads the whole secret, not one key of another path' );
		is( $failed, undef, 'with no failure' );
		FakeSafe::stop();
	};

	subtest "read_secret says a read failed when safe exists finds an empty secret ($what)" => sub {
		my $v = real_vault( $class, $KEYS => { data => {} } );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::read_secret( $v, $KEYS ) ], [ undef, 'failed' ],
			'an empty answer for a secret that is there is never nothing stored' );
		FakeSafe::stop();
	};

	subtest "read_secret says a read failed when the secret is there but get answers nothing ($what)" => sub {
		my $v = real_vault( $class, $KEYS => 'gone' );
		is_deeply( [ Genesis::Hook::_seal_custody::Openbao::read_secret( $v, $KEYS ) ], [ undef, 'failed' ],
			'a secret that safe exists found is never read as nothing stored' );
		FakeSafe::stop();
	};

	subtest "pre-deploy refuses a denied read of the outside copy, never calling it missing ($what)" => sub {
		my $r = predeploy_cluster( label => "real-denied-$class", health => { '10.0.20.5' => $OPEN },
			service => real_vault( $class, $KEYS => 'denied', $HANDOFF => 'denied' ) );
		FakeSafe::stop();
		is( $r->{rc}, 0, 'refuses' );
		like( $r->{text}, qr{could not read /?secret/lab/openbao/vault/seal/keys}, 'says it could not read the copy' );
		like( $r->{text}, qr/the vault denied the read/, 'says the read was denied' );
		unlike( $r->{text}, qr/holds neither/, 'never says the copy is missing' );
		unlike( $r->{text}, qr/403|Errors|permission/, 'never echoes what safe said' );
	};

	subtest "pre-deploy refuses a failed read of the outside copy, never calling it missing ($what)" => sub {
		my $r = predeploy_cluster( label => "real-failed-$class", health => { '10.0.20.5' => $OPEN },
			service => real_vault( $class, $KEYS => 'failed', $HANDOFF => 'failed' ) );
		FakeSafe::stop();
		is( $r->{rc}, 0, 'refuses' );
		like( $r->{text}, qr/the read did not finish/, 'says the read did not finish' );
		unlike( $r->{text}, qr/holds neither/, 'never says the copy is missing' );
	};

	subtest "pre-deploy refuses a denied read of the handoff record ($what)" => sub {
		my $r = predeploy_cluster( label => "real-handoff-$class", health => { '10.0.20.5' => $OPEN },
			service => real_vault( $class, $HANDOFF => 'denied' ) );
		FakeSafe::stop();
		is( $r->{rc}, 0, 'refuses' );
		like( $r->{text}, qr{could not read /?secret/lab/openbao/vault/seal/handoff}, 'names the handoff record' );
		unlike( $r->{text}, qr/holds neither/, 'never says the record is missing' );
	};

	subtest "pre-deploy tells a refused read of the in-cluster copy from an empty one ($what)" => sub {
		my $in_cluster = sub {
			my ( $label, $answer ) = @_;
			FakeSafe::start( defined($answer) ? ( 'secret/vault/seal/keys' => $answer ) : () );
			my $r = predeploy_cluster( label => "real-target-$label-$class", health => { '10.0.20.5' => $OPEN },
				target_vault => bless( { url => 'https://10.0.20.5', name => 'lab-openbao' }, $class ) );
			FakeSafe::stop();
			return $r;
		};
		my $r = $in_cluster->( 'denied', 'denied' );
		is( $r->{rc}, 0, 'refuses' );
		like( $r->{text}, qr{could not read secret/vault/seal/keys through}, 'says the in-cluster read failed' );
		unlike( $r->{text}, qr/nothing to copy/, 'never says the cluster holds nothing' );
		unlike( $r->{text}, qr/403|Errors|permission/, 'never echoes what safe said' );
		$r = $in_cluster->( 'failed', 'failed' );
		like( $r->{text}, qr{could not read secret/vault/seal/keys through}, 'says so for a read that did not finish' );
		$r = $in_cluster->( 'absent', undef );
		like( $r->{text}, qr/nothing to copy/, 'says an empty cluster copy holds nothing' );
		$r = $in_cluster->( 'present', { data => { key1 => share('INONE'), key2 => share('INTWO'), key3 => share('INTHREE') } } );
		like( $r->{text}, qr/get --keys/, 'gives the copy command for a copy that is there' );
		ok( no_value_or_digest( $r->{text}, map { share($_) } qw/INONE INTWO INTHREE/ ), 'prints no value and no digest of one' );
	};

	subtest "pre-deploy still finds a missing copy missing, and a copy that is there ($what)" => sub {
		my $r = predeploy_cluster( label => "real-absent-$class", health => { '10.0.20.5' => $OPEN },
			service => real_vault($class) );
		FakeSafe::stop();
		is( $r->{rc}, 0, 'refuses a cluster with no outside copy' );
		like( $r->{text}, qr/holds neither/, 'says the copy is missing' );

		$r = predeploy_cluster( label => "real-present-$class", health => { '10.0.20.5' => $OPEN },
			service => real_vault( $class, $KEYS => $THREE ) );
		FakeSafe::stop();
		is( $r->{rc}, 1, 'goes ahead with a copy that reaches the threshold' );
		is( read_file( $r->{file} ), join( "\n", map { share($_) } qw/REALONE REALTWO REALTHREE/ ), 'hands on the keys' );
	};
}

# --- pre-deploy: the exodus record, read by the real Genesis::Env ----------------

# Genesis 3.2.0's exodus_lookup checks has() first, and has() answers false
# for a check that failed, so a denied or unreachable vault reads as no
# exodus record, which is a fresh environment. RealExodusEnv takes
# exodus_lookup from the Genesis::Env of the library under test, and only
# says where the record is and which vault holds it.
package RealExodusEnv {
	require Genesis::Env;
	our @ISA = ('Genesis::Env');
	no strict 'refs';
	*{"RealExodusEnv::$_"} = \&{"MockPreEnv::$_"} for qw/new name notify secrets_base secrets_store lookup manifest_lookup/;
	sub vault        { $_[0]->{exodus_vault} }
	sub exodus_mount { '/secret/exodus/' }
	sub exodus_slug  { 'lab-openbao/openbao' }
}

my $EXODUS = 'secret/exodus/lab-openbao/openbao';

for my $kind (@VAULT_KINDS) {
	my ( $what, $class ) = @$kind;
	my $silent = sub {
		my ( $label, $record ) = @_;
		my $v = real_vault( $class, defined($record) ? ( $EXODUS => $record ) : () );
		my $r = predeploy_cluster( label => "exodus-$label-$class", env => 'RealExodusEnv', exodus_vault => $v );
		FakeSafe::stop();
		return $r;
	};

	subtest "pre-deploy counts a denied read of the exodus record as deployed ($what)" => sub {
		my $r = $silent->( 'denied', 'denied' );
		is( $r->{rc}, 0, 'refuses, because no node answers and the environment may have been deployed' );
		like( $r->{text}, qr/could not read this environment's exodus record/, 'says it could not read the exodus record' );
		unlike( $r->{text}, qr/has been deployed before/, 'never says the environment was deployed' );
		like( $r->{text}, qr{secret/exodus/lab-openbao/openbao}, 'names the record' );
		unlike( $r->{text}, qr/403|Errors|permission/, 'never echoes what safe said' );
	};

	subtest "pre-deploy counts a failed read of the exodus record as deployed ($what)" => sub {
		my $r = $silent->( 'failed', 'failed' );
		is( $r->{rc}, 0, 'refuses' );
		like( $r->{text}, qr/could not read this environment's exodus record/, 'says it could not read the exodus record' );
	};

	subtest "pre-deploy reads an exodus record that is there, and one that is not ($what)" => sub {
		my $r = $silent->( 'present', { data => { dns => 'openbao.bosh' } } );
		is( $r->{rc}, 0, 'refuses a deployed environment whose nodes are silent' );
		like( $r->{text}, qr/has been deployed before/, 'says it was deployed before' );
		is( $silent->( 'absent', undef )->{rc}, 1, 'goes ahead when there is no record, as on a first deploy' );
	};
}

# --- pre-deploy: the outside copy must be this cluster's --------------------------

# no_value_or_digest - the text shows no value, and no digest of one
sub no_value_or_digest {
	my ( $text, @values ) = @_;
	for my $v (@values) {
		return 0 if index( $text, $v ) >= 0 || index( $text, sha256_hex($v) ) >= 0;
	}
	return 1;
}

my @IN = ( share('INCLUSTERONE'), share('INCLUSTERTWO'), share('INCLUSTERTHREE') );

subtest 'pre-deploy refuses an outside copy from an earlier cluster' => sub {
	my @old = ( share('OLDKEYONE'), share('OLDKEYTWO'), share('OLDKEYTHREE') );
	my $r = predeploy_cluster( label => 'stale', health => { '10.0.20.5' => $OPEN }, target => $IN_CLUSTER,
		data => { key1 => $old[0], key2 => $old[1], key3 => $old[2] } );
	is( $r->{rc}, 0, 'refuses' );
	ok( !-e $r->{file}, 'writes no key file' );
	like( $r->{text}, qr/key1, key2, key3 in the copy/, 'names the keys that do not match' );
	like( $r->{text}, qr/do not match/, 'says they do not match the cluster\'s own copy' );
	ok( no_value_or_digest( $r->{text}, @old, @IN ), 'prints no value and no digest of one' );
	is_deeply( $r->{target_reads}, ['secret/vault/seal/keys'], 'reads the cluster copy through the checked target' );
};

subtest 'pre-deploy refuses an outside copy with one key from elsewhere' => sub {
	my $r = predeploy_cluster( label => 'part-stale', health => { '10.0.20.5' => $OPEN }, target => $IN_CLUSTER,
		data => { key1 => $IN[0], key2 => $IN[1], key3 => share('OLDKEYTHREE') } );
	is( $r->{rc}, 0, 'refuses' );
	like( $r->{text}, qr{and key3 in the copy at /?secret/lab/openbao/vault/seal/keys does not match}, 'names only the key that differs' );
	ok( no_value_or_digest( $r->{text}, share('OLDKEYTHREE'), @IN ), 'prints no value and no digest of one' );
};

subtest 'pre-deploy hands on an outside copy that matches the cluster copy' => sub {
	my $r = predeploy_cluster( label => 'match', health => { '10.0.20.5' => $OPEN }, target => $IN_CLUSTER,
		data => { key1 => $IN[2], key2 => "$IN[0]\n", key3 => $IN[1] } );
	is( $r->{rc}, 1, 'goes ahead, whatever the key order and a trailing newline' );
	is( read_file( $r->{file} ), join( "\n", $IN[2], $IN[0], $IN[1] ), 'writes the outside copy' );
	ok( no_value_or_digest( $r->{text}, @IN ), 'prints no value and no digest of one' );
};

subtest 'pre-deploy matches a share stored in hex against the same share in base64' => sub {
	my @hex = map { share($_) } qw/HEXONE HEXTWO HEXTHREE/;
	require MIME::Base64;
	my @b64 = map { my $b = MIME::Base64::encode_base64( pack( 'H*', $_ ), '' ); $b } @hex;
	my $r = predeploy_cluster( label => 'hex-b64', health => { '10.0.20.5' => $OPEN },
		target => { url => 'https://10.0.20.5', data => { key1 => $hex[0], key2 => $hex[1], key3 => $hex[2] } },
		data => { key1 => $b64[0], key2 => $b64[1], key3 => $b64[2] } );
	is( $r->{rc}, 1, 'goes ahead' );
	ok( no_value_or_digest( $r->{text}, @hex, @b64 ), 'prints no value and no digest of one' );
};

subtest 'pre-deploy hands on the outside copy when the cluster holds none' => sub {
	my $r = predeploy_cluster( label => 'no-inside', health => { '10.0.20.5' => $OPEN }, target => { url => 'https://10.0.20.5', data => {} },
		data => { key1 => share('KEYONE'), key2 => share('KEYTWO'), key3 => share('KEYTHREE') } );
	is( $r->{rc}, 1, 'goes ahead, as for a cluster this kit initialized' );
};

subtest 'pre-deploy says when it could not compare with the cluster copy' => sub {
	my $r = predeploy_cluster( label => 'no-compare', health => { '10.0.20.5' => $OPEN }, target => { %$IN_CLUSTER, deny => 1 },
		data => { key1 => share('KEYONE'), key2 => share('KEYTWO'), key3 => share('KEYTHREE') } );
	is( $r->{rc}, 1, 'goes ahead, because the copy reaches the threshold' );
	like( $r->{text}, qr/could not compare/, 'says the comparison did not happen' );
};

# --- pre-deploy: a plain copy beside a handoff record goes to no one --------------

# One of the two belongs to an earlier cluster, and a sealed node cannot
# say which, so pre-deploy hands no plain key to the unseal after the
# deploy, which would send them to this cluster before any holder is asked.
my @PLAIN = map { share($_) } qw/PLAINONE PLAINTWO PLAINTHREE/;
my %PLAIN = ( key1 => $PLAIN[0], key2 => $PLAIN[1], key3 => $PLAIN[2] );

subtest 'pre-deploy hands on no plain keys when a handoff record is also there' => sub {
	for my $case (
		[ 'initialized, holder mode', { '10.0.20.5' => $OPEN },   1, $HOLDERS ],
		[ 'sealed, holder mode',      { '10.0.20.5' => $SEALED }, 1, $HOLDERS ],
		[ 'fresh, holder mode',       { '10.0.20.5' => $FRESH },  1, $HOLDERS ],
		[ 'initialized',              { '10.0.20.5' => $OPEN },   0 ],
		[ 'sealed',                   { '10.0.20.5' => $SEALED }, 0 ],
		[ 'fresh',                    { '10.0.20.5' => $FRESH },  1 ],
	) {
		my ( $state, $health, $goes, $holders ) = @$case;
		my $r = predeploy_cluster( label => "beside-$state", health => $health, data => {%PLAIN}, handoff => 1, holders => $holders );
		is( $r->{rc}, $goes, $goes ? "goes ahead, since the holders may unseal it or nothing is sealed ($state)"
			: "refuses, since every node would end sealed ($state)" );
		like( $r->{text}, $goes ? qr/\A(?!.*Refusing)/s : qr/Refusing to deploy/, ( $goes ? 'does not refuse' : 'says it refuses' ) . " ($state)" );
		ok( !-e $r->{file}, "writes no key file ($state)" );
		like( $r->{text}, qr/earlier cluster/, "says one copy belongs to an earlier cluster ($state)" );
		like( $r->{text}, $goes ? qr/hands no keys to the unseal after deployment/ : qr/so nothing would unseal it, and a deploy would leave every node sealed/,
			( $goes ? 'says no key goes to the unseal' : 'says what a deploy would do' ) . " ($state)" );
		unlike( $r->{text}, qr/after deployment|seal holders or an operator/, "promises nothing after a deploy it refuses ($state)" ) unless $goes;
		like( $r->{text}, qr{safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/keys secret/lab/openbao/vault/seal/keys-retired},
			"names the move that retires the plain copy ($state)" );
		like( $r->{text}, qr{safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/handoff secret/lab/openbao/vault/seal/handoff-retired},
			"names the move that retires the handoff record ($state)" );
		ok( no_value_or_digest( $r->{text}, @PLAIN ), "prints no value and no digest of one ($state)" );
	}
};

subtest 'pre-deploy hands on no plain keys when the handoff check does not finish' => sub {
	my $r = predeploy_cluster( label => 'beside-denied', health => { '10.0.20.5' => $OPEN }, data => {%PLAIN}, deny_handoff => 1 );
	ok( !-e $r->{file}, 'writes no key file' );
	like( $r->{text}, qr/could not check/, 'says the check did not finish' );
	is( $r->{rc}, 0, 'refuses outside holder mode, since every node would end sealed' );
	like( $r->{text}, qr/Refusing to deploy/, 'says it refuses' );
	like( $r->{text}, qr/so nothing would unseal it, and a deploy would leave every node sealed/, 'says what a deploy would do' );
	unlike( $r->{text}, qr/after deployment/, 'promises nothing after a deploy it refuses' );
	$r = predeploy_cluster( label => 'beside-denied-holders', health => { '10.0.20.5' => $OPEN }, data => {%PLAIN}, deny_handoff => 1,
		holders => $HOLDERS );
	is( $r->{rc}, 1, 'goes ahead in holder mode' );
	like( $r->{text}, qr/hands none of them to the unseal after deployment/, 'says no key goes to the unseal in holder mode' );
	ok( !-e $r->{file}, 'still writes no key file in holder mode' );
	{
		local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
		$r = predeploy_cluster( label => 'beside-denied-override', health => { '10.0.20.5' => $OPEN }, data => {%PLAIN}, deny_handoff => 1 );
		is( $r->{rc}, 1, 'goes ahead when the override is set' );
		ok( !-e $r->{file}, 'still writes no key file under the override' );
	}
};

subtest 'pre-deploy deploys beside a handoff record when the override is set' => sub {
	local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
	my $r = predeploy_cluster( label => 'beside-override', health => { '10.0.20.5' => $OPEN }, data => {%PLAIN}, handoff => 1 );
	is( $r->{rc}, 1, 'goes ahead' );
	ok( !-e $r->{file}, 'writes no key file' );
	like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY is set/, 'says why' );
};

for my $kind (@VAULT_KINDS) {
	my ( $what, $class ) = @$kind;
	subtest "pre-deploy hands on no plain keys beside a handoff record through safe ($what)" => sub {
		my $r = predeploy_cluster( label => "real-beside-$class", health => { '10.0.20.5' => $OPEN }, holders => $HOLDERS,
			service => real_vault( $class, $KEYS => { data => {%PLAIN} }, $HANDOFF => { data => { share1 => 'CIPHERTEXT' } } ) );
		FakeSafe::stop();
		is( $r->{rc}, 1, 'goes ahead in holder mode' );
		ok( !-e $r->{file}, 'writes no key file' );
		$r = predeploy_cluster( label => "real-alone-$class", health => { '10.0.20.5' => $OPEN },
			service => real_vault( $class, $KEYS => { data => {%PLAIN} } ) );
		FakeSafe::stop();
		is( read_file( $r->{file} ), join( "\n", @PLAIN ), 'still hands on a plain copy that is alone' );
	};
}

done_testing;
