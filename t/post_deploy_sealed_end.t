#!/usr/bin/env perl
# Coverage for the end of hooks/post-deploy.pm, where a deploy that leaves
# an initialized cluster sealed on every node fails.
#
# A cluster whose every node is sealed serves nothing, though BOSH deployed
# it. Outside holder mode, where the holders unseal the cluster after the
# deploy, post-deploy fails such a deploy, says why the kit used no key,
# and names the next step, so the operator learns of it from the exit
# code. A node that is unsealed may lead followers that are still joining,
# and a node that does not answer, or a BOSH that lists none, leaves the
# kit unable to tell, so those only warn. A cluster that is the deploying
# vault belongs to Genesis core, which unseals it before this hook runs.
#
# The hook runs with the real unseal addon, against a cluster modeled on
# what OpenBao 2.7 answers on sys/seal-status: an uninitialized node says
# initialized false and sealed true with t 0, an initialized node that is
# sealed says initialized true and sealed true with no cluster_id, and an
# open node adds its cluster_id. On sys/health a sealed node answers HTTP
# 503 and an uninitialized one 501, each with a JSON body and without a
# cluster_id, which curl -sk prints with exit 0. On sys/unseal a node
# takes every share, right or wrong, and raises its progress, and only at
# the threshold does it combine them, when a wrong one ends the round with
# an error and the progress back at 0. safe passes on what `vault status`
# prints, and it turns the exit 2 of a sealed node into its own exit 1,
# saying "!! exit status 2" on stderr.
#
# Requires the real genesis Perl library on GENESIS_LIB or ~/.genesis/lib,
# same as the hooks themselves expect.

use v5.20;
use warnings;
use FindBin;
use File::Temp qw(tempdir);
use Test::More;
use JSON::PP;
use Digest::SHA ();
use lib "$FindBin::Bin/lib";
use FakeBosh;

require "$FindBin::Bin/../hooks/post-deploy.pm";
require "$FindBin::Bin/../hooks/addon-unseal~u.pm";
require "$FindBin::Bin/../hooks/addon-init~i.pm";

$ENV{OPENBAO_ACTIVE_WAIT} = 0;
$ENV{OPENBAO_UNSEAL_WAIT} = 0;
$ENV{OPENBAO_JOIN_WAIT}   = 0;
local $ENV{GENESIS_ENVIRONMENT} = 'lab-openbao';
my $tmp = tempdir( CLEANUP => 1 );

# share - a well-formed share, made from a label, as safe init stores one.
sub share { unpack( 'H*', Digest::SHA::sha256( $_[0] ) ) . '01' }
my @GOOD = map { share("GOOD$_") } 1 .. 3;
my @OLD  = map { share("OLD$_") } 1 .. 3;

package MockKit { sub new { bless {}, shift } sub path { "$FindBin::Bin/../$_[1]" } }

package MockEnv {
	sub new          { my ( $c, %a ) = @_; bless {%a}, $c }
	sub name         { 'lab-openbao' }
	sub bosh         { $_[0]{bosh} }
	sub secrets_base { '/secret/lab/openbao/' }
	sub lookup {
		my ( $self, $key, $default ) = @_;
		return $self->{holders} if $key eq 'params.seal_holders' && $self->{holders};
		return $default;
	}
}

# The deploying vault. data is the plain copy, and handoff puts a record
# beside it.
package MockVault {
	sub new  { my ( $c, %a ) = @_; bless { url => 'https://10.99.0.10:8200', name => 'mgmt-vault', %a }, $c }
	sub url  { $_[0]{url} }
	sub name { $_[0]{name} }
	sub has  { my ( $self, $path ) = @_; return $self->{handoff} && $path =~ m{vault/seal/handoff$} ? 1 : 0 }
	sub read_flattened_secret {
		my ( $self, $path ) = @_;
		return $self->{handoff} ? { share1 => 'CIPHERTEXT' } : undef if $path =~ m{vault/seal/handoff$};
		return $self->{data} && %{ $self->{data} } ? $self->{data} : undef if $path =~ m{vault/seal/keys$};
		return undef;
	}
}

package FakeInit {
	sub new     { my ( $c, %a ) = @_; bless {%a}, $c }
	sub perform { $_[0]{rc} }
}

package main;

{
	no warnings 'redefine', 'once';
	*Genesis::Hook::_seal_custody::Openbao::_lookup_name = sub { return () };
	*Service::Vault::find_by_target = sub { return () };
}

# deploy - run post-deploy after a deploy that BOSH reports as a success.
#   nodes     { ip => 'sealed', 'open', 'fresh', 'silent', 'errors', or
#             'late' }, where errors answers every request with an errors
#             body, as a proxy in front of a node that is down can, and
#             late is silent to the unseal addon and sealed afterwards
#   keys      what pre-deploy handed over, one key per line
#   vault     the deploying vault, a MockVault
#   holders   params.seal_holders, which makes this holder mode
#   bosh      FakeBosh options, which default to listing every node
#   target    whether the env's safe target answers, by default yes
#   init      the init addon's rc and the fields it leaves behind, and after
#             is each node once it has run, and bosh_after the FakeBosh
#             options from then on
# Only the keys in @GOOD open a node, and it opens with all three.
sub deploy {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local $ENV{GENESIS_DEPLOY_RC} = 0;
	my $file = "$tmp/predeploy-" . int( rand(1e9) );
	if ( $o{keys} ) {
		open( my $fh, '>', $file ) or die;
		print $fh join( "\n", @{ $o{keys} } );
		close $fh;
	}
	local $ENV{GENESIS_PREDEPLOY_DATAFILE} = $file;

	my %nodes = map { ( $_ => { state => $o{nodes}{$_}, progress => 0 } ) } keys %{ $o{nodes} };
	my %good  = map { ( $_ => 1 ) } @GOOD;
	my $seal_status = sub {
		my ($ip) = @_;
		my $n = $nodes{$ip};
		return ( '', 7, '' ) if !$n || $n->{state} eq 'silent';
		return ( '{"errors":["no healthy upstream"]}', 0, '' ) if $n->{state} eq 'errors';
		my %doc = (
			type => 'shamir', initialized => JSON::PP::true, sealed => JSON::PP::true,
			t => 3, n => 5, progress => $n->{progress}, recovery_seal => JSON::PP::false,
			migration => JSON::PP::false, storage_type => 'raft',
		);
		@doc{qw/initialized t n/} = ( JSON::PP::false, 0, 0 ) if $n->{state} eq 'fresh';
		@doc{qw/sealed cluster_name cluster_id/} = ( JSON::PP::false, 'vault-cluster-a', 'cluster-a' ) if $n->{state} eq 'open';
		return ( JSON::PP->new->canonical->encode( \%doc ), 0, '' );
	};
	# health - a sys/health body as OpenBao 2.7 writes it, whose HTTP code
	# curl -sk drops: 200 when open, 503 when sealed, 501 when uninitialized.
	my $health = sub {
		my ( $state, $id ) = @_;
		my %doc = (
			initialized => $state eq 'fresh' ? JSON::PP::false : JSON::PP::true,
			sealed      => $state eq 'open' ? JSON::PP::false : JSON::PP::true,
			standby     => $state eq 'open' ? JSON::PP::false : JSON::PP::true,
			replication_performance_mode => 'disabled', replication_dr_mode => 'disabled',
			server_time_utc => 1796950000, version => '2.7.2',
		);
		@doc{qw/cluster_name cluster_id/} = ( "vault-$id", $id ) if $state eq 'open';
		return JSON::PP->new->canonical->encode( \%doc );
	};
	my ( @said, @addon_said, @argv );
	# A node is named by its IPv4 address, or by its IPv6 address in the
	# brackets a URL needs. curl rejects an IPv6 address without them, so
	# such a request gets no answer here.
	my $NODE = qr{(?|\[([0-9a-f:]+)\]|([\d.]+))};
	my $answer = sub {
		my ( $cmd, $opts ) = @_;
		return $seal_status->($1) if $cmd =~ m{https://$NODE/v1/sys/seal-status\b};
		if ( $cmd =~ m{https://$NODE/v1/sys/unseal\b} ) {
			my $n = $nodes{$1};
			return ( '', 7, '' ) if !$n || $n->{state} eq 'silent';
			return ( '{"errors":["no healthy upstream"]}', 0, '' ) if $n->{state} eq 'errors';
			my $key = eval { JSON::PP::decode_json( $opts->{stdin} // '' )->{key} } // '';
			return ( '{"errors":["Vault is not initialized"]}', 0, '' ) if $n->{state} eq 'fresh';
			$n->{wrong}++ unless $good{$key};
			if ( ++$n->{progress} >= 3 ) {
				$n->{progress} = 0;
				return ( '{"errors":["cipher: message authentication failed"]}', 0, '' ) if delete $n->{wrong};
				$n->{state} = 'open';
			}
			return $seal_status->($1);
		}
		if ( $cmd =~ m{https://10\.99\.0\.10:8200/v1/sys/health\b} ) {
			return ( $health->( 'open', 'cluster-mgmt' ), 0, '' );
		}
		if ( $cmd =~ m{https://$NODE/v1/sys/health\b} ) {
			my $n = $nodes{$1};
			return ( '', 7, '' ) if !$n || $n->{state} eq 'silent';
			return ( '{"errors":["no healthy upstream"]}', 0, '' ) if $n->{state} eq 'errors';
			return ( $health->( $n->{state}, 'cluster-a' ), 0, '' );
		}
		if ( $cmd =~ m{https://$NODE/v1/sys/init\b} ) {
			my $n = $nodes{$1};
			return ( '', 7, '' ) if !$n || $n->{state} eq 'silent';
			return ( '{"errors":["no healthy upstream"]}', 0, '' ) if $n->{state} eq 'errors';
			return ( sprintf( '{"initialized":%s}', $n->{state} eq 'fresh' ? 'false' : 'true' ), 0, '' );
		}
		if ( $cmd =~ /^safe -T lab-openbao vault status/ ) {
			my ($first) = sort keys %nodes;
			return ( '', 1, "!! Target 'lab-openbao' (from -T) not found in ~/.saferc\n" )
				if exists( $o{target} ) && !$o{target} || !$first || $nodes{$first}{state} eq 'silent';
			my $st = $nodes{$first}{state};
			my @exit = $st eq 'open' ? ( 0, '' ) : ( 1, "!! exit status 2\n" );
			return $cmd =~ /json/
				? ( sprintf( '{"initialized":%s,"sealed":%s}', $st eq 'fresh' ? 'false' : 'true', $st eq 'open' ? 'false' : 'true' ), @exit )
				: ( sprintf( "Initialized        %s\nSealed             %s", $st eq 'fresh' ? 'false' : 'true', $st eq 'open' ? 'false' : 'true' ), @exit );
		}
		return ( '', 1, "!! unexpected command\n" );
	};
	# A late node is still starting while the unseal addon runs, so curl
	# times out on it then, and it answers sealed by the time post-deploy
	# checks, as nodes can after a stemcell upgrade.
	my $runner = sub {
		my $who = shift // 'hook';
		return sub {
			my $opts = ref( $_[0] ) eq 'HASH' ? shift : {};
			push @argv, @_;
			my $cmd = join( ' ', @_ );
			return ( '', 28, '' )
				if $who eq 'addon' && $cmd =~ m{https://$NODE/v1/sys/} && ( $nodes{$1}{state} // '' ) eq 'late';
			return $answer->( $cmd, $opts );
		};
	};
	local *Genesis::Hook::PostDeploy::Openbao::run   = $runner->('hook');
	local *Genesis::Hook::Addon::Openbao::Unseal::run = $runner->('addon');
	my $record = sub { my $to = shift; return sub { my $f = shift // ''; push @$to, @_ ? sprintf( $f, @_ ) : $f } };
	local *Genesis::Hook::PostDeploy::Openbao::info   = $record->( \@said );
	local *Genesis::Hook::Addon::Openbao::Unseal::info = $record->( \@said );
	local *Genesis::Hook::PostDeploy::Openbao::_ensure_target          = sub { };
	local *Genesis::Hook::PostDeploy::Openbao::_setup_doomsday_approle = sub { };

	my $bosh = FakeBosh->new( %{ $o{bosh} // { ips => [ sort keys %nodes ] } } );
	my $env  = MockEnv->new( bosh => $bosh, holders => $o{holders} );
	my $vault = $o{vault} // MockVault->new( data => { map { ( "key$_" => $GOOD[ $_ - 1 ] ) } 1 .. 3 } );
	my $unseals = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::init = sub {
		my ( $class, %a ) = @_;
		$unseals++;
		return bless { env_obj => $env, vault_obj => $vault, seal_keys => $a{seal_keys}, allow_prompts => $a{allow_prompts} }, $class;
	};
	local *Genesis::Hook::Addon::Openbao::Unseal::env   = sub { $_[0]{env_obj} };
	local *Genesis::Hook::Addon::Openbao::Unseal::vault = sub { $_[0]{vault_obj} };
	local *Genesis::Hook::Addon::Openbao::Init::init = sub {
		die "init must not run\n" unless $o{init};
		$nodes{$_}{state} = $o{after}{$_} for keys %{ $o{after} // {} };
		$bosh->{$_} = $o{bosh_after}{$_} for keys %{ $o{bosh_after} // {} };
		return FakeInit->new( %{ $o{init} } );
	};

	my $self = bless { kit => MockKit->new, env => $env, interactive => 0 }, 'Genesis::Hook::PostDeploy::Openbao';
	my $rc = $self->perform;
	my $text = join( "\n", @said );
	return {
		rc      => $rc,
		text    => $text,
		unseals => $unseals,
		nodes   => { map { ( $_ => $nodes{$_}{state} ) } keys %nodes },
		leaked  => scalar( grep { my $k = $_; index( $text, $k ) >= 0 || grep { index( $_, $k ) >= 0 } @argv } @GOOD, @OLD ),
	};
}

my %SEALED = ( '10.0.20.5' => 'sealed', '10.0.20.6' => 'sealed', '10.0.20.7' => 'sealed' );
my %FRESH  = map { ( $_ => 'fresh' ) } keys %SEALED;
my $BOTH   = MockVault->new( data => { map { ( "key$_" => $OLD[ $_ - 1 ] ) } 1 .. 3 }, handoff => 1 );

subtest 'a deploy fails when a handoff record beside the plain copy leaves every node sealed' => sub {
	my $r = deploy( nodes => {%SEALED}, vault => $BOTH );
	ok( !$r->{rc}, 'fails, so the deploy exits non-zero' );
	like( $r->{text}, qr/every node is sealed/, 'says every node is sealed' );
	like( $r->{text}, qr/used no unseal key, because the deploying vault holds both/, 'says why the kit used no key' );
	my ($end) = $r->{text} =~ /(OpenBAO is deployed, but every node is sealed.*)/s;
	like( $end // '', qr{\Qsafe -T mgmt-vault move -d secret/lab/openbao/vault/seal/keys secret/lab/openbao/vault/seal/keys-retired\E},
		'names, with the error, the command that retires the plain copy' );
	like( $end // '', qr{\Qsafe -T mgmt-vault move -d secret/lab/openbao/vault/seal/handoff secret/lab/openbao/vault/seal/handoff-retired\E},
		'names, with the error, the command that retires the handoff record' );
	like( $end // '', qr/Then unseal it with: \S*genesis lab-openbao do unseal/, 'then names genesis <env> do unseal' );
	is( $r->{unseals}, 1, 'tries the unseal once' );
	is( $r->{leaked}, 0, 'never says or passes on argv a key' );
};

subtest 'a sealed end names the override for sites that unseal by hand' => sub {
	my $r = deploy( nodes => {%SEALED}, vault => $BOTH );
	like( $r->{text}, qr/OPENBAO_DEPLOY_SEALED=yes/, 'names the override' );
};

subtest 'OPENBAO_DEPLOY_SEALED lets a deploy end sealed, with a warning' => sub {
	for my $value (qw/1 y yes true YES/) {
		local $ENV{OPENBAO_DEPLOY_SEALED} = $value;
		my $r = deploy( nodes => {%SEALED}, vault => $BOTH );
		ok( $r->{rc}, "succeeds when it is $value" );
		like( $r->{text}, qr/every node is sealed/, "still says every node is sealed when it is $value" );
		like( $r->{text}, qr/OPENBAO_DEPLOY_SEALED is set/, "says the override let it through when it is $value" );
		like( $r->{text}, qr/genesis lab-openbao do unseal/, "still names genesis <env> do unseal when it is $value" );
		unlike( $r->{text}, qr/ERROR/, "reports no error when it is $value" );
	}
	for my $value ( '0', 'no', 'false', '' ) {
		local $ENV{OPENBAO_DEPLOY_SEALED} = $value;
		ok( !deploy( nodes => {%SEALED}, vault => $BOTH )->{rc}, "still fails when it is '$value'" );
	}
};

subtest 'OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY lets a deploy end sealed too, since it means keys by hand' => sub {
	for my $vault ( [ 'both copies', $BOTH ], [ 'no keys', MockVault->new ] ) {
		my ( $label, $v ) = @$vault;
		local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'yes';
		my $r = deploy( nodes => {%SEALED}, vault => $v );
		ok( $r->{rc}, "succeeds ($label)" );
		like( $r->{text}, qr/every node is sealed/, "still says every node is sealed ($label)" );
		like( $r->{text}, qr/OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY is set, so the deploy succeeds/, "names the override that let it through ($label)" );
		like( $r->{text}, qr/genesis lab-openbao do unseal/, "still names genesis <env> do unseal ($label)" );
		unlike( $r->{text}, qr/ERROR/, "reports no error ($label)" );
	}
	local $ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} = 'no';
	ok( !deploy( nodes => {%SEALED}, vault => $BOTH )->{rc}, 'still fails when it is no' );
};

subtest 'OPENBAO_DEPLOY_SEALED leaves a lost init answer failing' => sub {
	local $ENV{OPENBAO_DEPLOY_SEALED} = 'yes';
	my %fresh = map { ( $_ => 'fresh' ) } keys %SEALED;
	my $r = deploy( nodes => \%fresh, target => 0, init => { rc => 0, initialized => 1, answer_lost => 1 },
		after => { '10.0.20.5' => 'sealed' } );
	ok( !$r->{rc}, 'fails, since nothing can ever unseal it' );
};

subtest 'a deploy fails when the handed keys open no node' => sub {
	my $r = deploy( nodes => {%SEALED}, keys => \@OLD );
	ok( !$r->{rc}, 'fails' );
	like( $r->{text}, qr/3 unseal keys that pre-deploy handed over, and no node opened/, 'says the keys it used opened nothing' );
	like( $r->{text}, qr/no node opened with them, so they may belong to an earlier cluster/, 'says the keys may be an earlier cluster\'s' );
	is( $r->{unseals}, 1, 'tries the unseal once' );
	like( $r->{text}, qr/genesis lab-openbao do unseal/, 'names genesis <env> do unseal' );
	is( $r->{leaked}, 0, 'never says or passes on argv a key' );
};

subtest 'a deploy fails when the shares init made open no node, and says init made them' => sub {
	my $r = deploy( nodes => {%FRESH}, target => 0, init => { rc => 1, initialized => 1, seal_keys => [@OLD] },
		after => {%SEALED} );
	ok( !$r->{rc}, 'fails' );
	like( $r->{text}, qr/gave every node the 3 unseal keys that init made, and no node opened/, 'says init made the keys it used' );
	unlike( $r->{text}, qr/pre-deploy handed over/, 'does not say pre-deploy handed them over' );
	unlike( $r->{text}, qr/earlier cluster/, 'does not call keys that init just made an earlier cluster\'s' );
	is( $r->{unseals}, 1, 'tries the unseal once' );
	is( $r->{leaked}, 0, 'never says or passes on argv a key' );
};

subtest 'a deploy whose nodes did not answer the unseal says no key reached them' => sub {
	my %late = map { ( $_ => 'late' ) } keys %SEALED;
	my $r = deploy( nodes => {%late}, keys => \@GOOD );
	ok( !$r->{rc}, 'fails' );
	like( $r->{text}, qr/had the 3 unseal keys that pre-deploy handed over, but no node answered while it unsealed, so no key reached a node/,
		'says no node answered the unseal' );
	unlike( $r->{text}, qr/no node opened with them/, 'does not say the keys opened nothing' );
	like( $r->{text}, qr/genesis lab-openbao do unseal/, 'names genesis <env> do unseal, which the same keys can still open' );
	is( $r->{leaked}, 0, 'never says or passes on argv a key' );
};

subtest 'a deploy fails when the deploying vault holds no keys' => sub {
	my $r = deploy( nodes => {%SEALED}, vault => MockVault->new );
	ok( !$r->{rc}, 'fails' );
	like( $r->{text}, qr{used no unseal key, because the deploying vault holds none at /secret/lab/openbao/vault/seal/keys}, 'says where it looked' );
	like( $r->{text}, qr/genesis lab-openbao do unseal/, 'names genesis <env> do unseal' );
};

subtest 'outside holder mode, a lone handoff record names the holders and not an empty path' => sub {
	my $r = deploy( nodes => {%SEALED}, vault => MockVault->new( handoff => 1 ) );
	ok( !$r->{rc}, 'fails' );
	like( $r->{text}, qr{used no unseal key, because the deploying vault holds no unseal keys at /secret/lab/openbao/vault/seal/keys, only a handoff record at /secret/lab/openbao/vault/seal/handoff},
		'names the record' );
	like( $r->{text}, qr/seal holders named there keep the shares, while params\.seal_holders is not set/, 'says the holders keep the shares' );
	unlike( $r->{text}, qr/holds none at/, 'does not say only that the path is empty' );
	unlike( $r->{text}, qr/safe -T mgmt-vault move/, 'names no retire command, since there is one copy' );
	like( $r->{text}, qr/genesis lab-openbao do unseal/, 'names genesis <env> do unseal' );
};

subtest 'a deploy with good keys unseals every node and succeeds' => sub {
	my $r = deploy( nodes => {%SEALED}, keys => \@GOOD );
	ok( $r->{rc}, 'succeeds' );
	is_deeply( [ sort values %{ $r->{nodes} } ], [qw/open open open/], 'every node is open' );
	unlike( $r->{text}, qr/ERROR/, 'reports no error' );
	is( $r->{leaked}, 0, 'never says or passes on argv a key' );
};

subtest 'a deploy unseals nodes that the safe target cannot reach, and succeeds' => sub {
	my $r = deploy( nodes => {%SEALED}, keys => \@GOOD, target => 0 );
	ok( $r->{rc}, 'succeeds' );
	is( $r->{unseals}, 1, 'runs the unseal once' );
	is_deeply( [ sort values %{ $r->{nodes} } ], [qw/open open open/], 'every node is open' );
};

subtest 'a deploy unseals the nodes that answer beside a silent one, when safe cannot reach the cluster' => sub {
	my $r = deploy( nodes => { %SEALED, '10.0.20.5' => 'silent' }, keys => \@GOOD, target => 0 );
	ok( $r->{rc}, 'succeeds' );
	is( $r->{unseals}, 1, 'runs the unseal once' );
	is_deeply( [ map { $r->{nodes}{$_} } sort keys %SEALED ], [qw/silent open open/], 'opens every node that answers' );
	is( $r->{leaked}, 0, 'never says or passes on argv a key' );
};

subtest 'a holder-mode deploy that leaves every node sealed still succeeds' => sub {
	my $r = deploy( nodes => {%SEALED}, vault => MockVault->new( handoff => 1 ), holders => [ { name => 'a' } ] );
	ok( $r->{rc}, 'succeeds, since the holders unseal it' );
	unlike( $r->{text}, qr/ERROR/, 'reports no error' );
	like( $r->{text}, qr/genesis do lab-openbao -- unseal/, 'keeps its existing message' );
};

my %SEALED6 = ( 'fd00:20::5' => 'sealed', 'fd00:20::6' => 'sealed', 'fd00:20::7' => 'sealed' );

subtest 'a sealed cluster on IPv6 addresses fails the deploy' => sub {
	my $r = deploy( nodes => {%SEALED6}, vault => MockVault->new );
	ok( !$r->{rc}, 'fails' );
	like( $r->{text}, qr/every node is sealed/, 'says every node is sealed' );
	unlike( $r->{text}, qr/Could not tell/, 'does not count the nodes as silent' );
};

subtest 'a deploy with good keys unseals every node on IPv6 addresses' => sub {
	my $r = deploy( nodes => {%SEALED6}, keys => \@GOOD, target => 0 );
	ok( $r->{rc}, 'succeeds' );
	is_deeply( [ sort values %{ $r->{nodes} } ], [qw/open open open/], 'every node is open' );
	is( $r->{leaked}, 0, 'never says or passes on argv a key' );
};

subtest 'a fresh cluster on IPv6 addresses is initialized' => sub {
	my %fresh6 = map { ( $_ => 'fresh' ) } keys %SEALED6;
	my $r = deploy( nodes => \%fresh6, target => 0, init => { rc => 1, initialized => 1, seal_keys => [@GOOD] }, after => {%SEALED6} );
	ok( $r->{rc}, 'succeeds' );
	like( $r->{text}, qr/Detected .*uninitialized OpenBAO/, 'finds every node uninitialized, so init runs' );
	unlike( $r->{text}, qr/Could not tell whether OpenBAO is initialized/, 'does not count the nodes as silent' );
	is_deeply( [ sort values %{ $r->{nodes} } ], [qw/open open open/], 'every node is open' );
};

subtest 'a follower on an IPv6 address waits to join' => sub {
	my $r = deploy( nodes => { %SEALED6, 'fd00:20::7' => 'fresh' }, keys => \@GOOD );
	ok( $r->{rc}, 'succeeds, since two nodes are open' );
	like( $r->{text}, qr/has not joined the cluster/, 'holds the follower back until it joins' );
	is( $r->{leaked}, 0, 'never says or passes on argv a key' );
};

subtest 'a partly sealed cluster does not fail the deploy' => sub {
	my $r = deploy( nodes => { %SEALED, '10.0.20.5' => 'open' }, vault => $BOTH );
	ok( $r->{rc}, 'succeeds, since followers may still be joining' );
	unlike( $r->{text}, qr/every node is sealed/, 'does not say every node is sealed' );
};

subtest 'a sealed cluster with a silent node only warns' => sub {
	my $r = deploy( nodes => { %SEALED, '10.0.20.7' => 'silent' }, vault => $BOTH );
	ok( $r->{rc}, 'succeeds, since the silent node may be open' );
	like( $r->{text}, qr/Could not tell whether every OpenBAO node is unsealed/, 'says it cannot tell' );
	like( $r->{text}, qr/genesis lab-openbao do unseal/, 'names genesis <env> do unseal' );
};

subtest 'a node that answers without a seal status counts as silent' => sub {
	my $r = deploy( nodes => { %SEALED, '10.0.20.7' => 'errors' }, vault => $BOTH );
	ok( $r->{rc}, 'succeeds, since that node may be open' );
	like( $r->{text}, qr/Could not tell whether every OpenBAO node is unsealed/, 'says it cannot tell' );
	unlike( $r->{text}, qr/ERROR/, 'reports no error' );
};

subtest 'a node that BOSH lists with no IP counts as silent' => sub {
	my $r = deploy( nodes => { '10.0.20.5' => 'sealed', '10.0.20.6' => 'sealed' }, vault => $BOTH,
		bosh => { ips => [ '10.0.20.5', '10.0.20.6', '' ] } );
	ok( $r->{rc}, 'succeeds, since that node may be open' );
	like( $r->{text}, qr/Could not tell whether every OpenBAO node is unsealed/, 'says it cannot tell' );
};

subtest 'a sealed cluster that BOSH cannot list only warns' => sub {
	my $r = deploy( nodes => {%SEALED}, vault => $BOTH, bosh => { fail => [ '', 1, "!! director unreachable\n" ] } );
	ok( $r->{rc}, 'succeeds, since it cannot tell' );
	like( $r->{text}, qr/Could not tell whether every OpenBAO node is unsealed/, 'says it cannot tell' );
};

subtest 'a sealed cluster that is the deploying vault is left to Genesis' => sub {
	my $r = deploy( nodes => {%SEALED}, vault => MockVault->new( url => 'https://10.0.20.5' ) );
	ok( $r->{rc}, 'succeeds, since Genesis core unseals its own secrets vault' );
	like( $r->{text}, qr/deploying vault is this OpenBAO, so the kit takes no key from it, and the unseal that Genesis runs for its own secrets vault before this hook did not open it/,
		'says the unseal Genesis ran before the hook did not open it' );
	unlike( $r->{text}, qr/Genesis unseals it after the deploy/, 'does not say Genesis has yet to unseal it' );
	like( $r->{text}, qr/genesis lab-openbao do unseal/, 'names genesis <env> do unseal' );
};

subtest 'an init whose answer was lost fails the deploy without pointing at unseal' => sub {
	my %fresh = map { ( $_ => 'fresh' ) } keys %SEALED;
	my $r = deploy( nodes => \%fresh, target => 0, init => { rc => 0, initialized => 1, answer_lost => 1 },
		after => { '10.0.20.5' => 'sealed' } );
	ok( !$r->{rc}, 'fails' );
	like( $r->{text}, qr/can never be unsealed/, 'says the cluster can never be unsealed' );
	unlike( $r->{text}, qr/do unseal/, 'never points at unseal, which cannot help' );
	is( $r->{unseals}, 0, 'tries no unseal' );
};

# A lost init answer is known the moment init returns, so no later probe
# of the nodes, and no override, can change the verdict.
my %LOST  = ( nodes => {%FRESH}, target => 0, init => { rc => 0, initialized => 1, answer_lost => 1 } );
for my $case (
	[ 'a node is silent after init', after => { '10.0.20.5' => 'sealed', '10.0.20.6' => 'sealed', '10.0.20.7' => 'silent' } ],
	[ 'BOSH cannot list the nodes after init', after => { '10.0.20.5' => 'sealed' },
		bosh_after => { fail => [ '', 1, "!! director unreachable\n" ] } ],
	[ 'the cluster is in holder mode', after => { '10.0.20.5' => 'sealed' }, holders => [ { name => 'a' } ],
		vault => MockVault->new( handoff => 1 ) ],
	[ 'OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY is set', after => { '10.0.20.5' => 'sealed' }, env => 'OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY' ],
) {
	my ( $label, %o ) = @$case;
	subtest "an init whose answer was lost fails the deploy when $label" => sub {
		local $ENV{ $o{env} } = 'yes' if $o{env};
		my $r = deploy( %LOST, %o );
		ok( !$r->{rc}, 'fails' );
		like( $r->{text}, qr/can never be unsealed/, 'says the cluster can never be unsealed' );
		like( $r->{text}, qr/Recreate it on fresh disks/, 'points at init\'s recovery' );
		unlike( $r->{text}, qr/do unseal/, 'never points at unseal, which cannot help' );
		unlike( $r->{text}, qr/Could not tell/, 'does not say it could not tell' );
		is( $r->{unseals}, 0, 'tries no unseal' );
	};
}

subtest 'a cluster that no node reports initialized is left to the init check' => sub {
	my %fresh = map { ( $_ => 'fresh' ) } keys %SEALED;
	my $r = deploy( nodes => \%fresh, target => 0, init => { rc => 1, initialized => 1 } );
	ok( $r->{rc}, 'succeeds, since auto-init judges an uninitialized cluster' );
	is( $r->{unseals}, 0, 'tries no unseal, which cannot open a node that holds nothing' );
	unlike( $r->{text}, qr/every node is sealed/, 'does not say every node is sealed' );
};

subtest 'the sealed end says why for every key outcome, naming no key' => sub {
	my $keys    = '/secret/lab/openbao/vault/seal/keys';
	my $handoff = '/secret/lab/openbao/vault/seal/handoff';
	my $why     = \&Genesis::Hook::PostDeploy::Openbao::_no_key_reason;
	like( $why->( { source => 'handed', count => 3 } ), qr/^gave every node the 3 unseal keys that pre-deploy handed over, and no node opened with them, so they may belong to an earlier cluster$/, 'handed keys' );
	like( $why->( { source => 'handed', count => 3, origin => 'pre-deploy' } ), qr/^gave every node the 3 unseal keys that pre-deploy handed over, and no node opened/, 'keys from pre-deploy' );
	like( $why->( { source => 'handed', count => 5, origin => 'init' } ), qr/^gave every node the 5 unseal keys that init made, and no node opened with them$/, 'keys from init' );
	like( $why->( { source => 'backup', count => 2, path => $keys } ), qr/^gave every node the 2 unseal keys at \Q$keys\E, and no node opened with them, so they may belong to an earlier cluster$/, 'backup keys' );
	like( $why->( { source => 'backup', count => 2, path => $keys, answered => 1 } ), qr/^gave every node the 2 unseal keys at \Q$keys\E, and no node opened/,
		'backup keys that a node answered' );
	like( $why->( { source => 'backup', count => 2, path => $keys, answered => 0 } ),
		qr/^had the 2 unseal keys at \Q$keys\E, but no node answered while it unsealed, so no key reached a node$/, 'backup keys that no node answered' );
	like( $why->( { source => 'handed', count => 3, origin => 'init', answered => 0 } ),
		qr/^had the 3 unseal keys that init made, but no node answered while it unsealed/, 'init keys that no node answered' );
	like( $why->( { none => 'both_copies', path => $keys, handoff => $handoff } ),
		qr/^used no unseal key, because the deploying vault holds both unseal keys at \Q$keys\E and a handoff record at \Q$handoff\E/, 'both copies' );
	like( $why->( { none => 'handoff_unchecked', path => $keys, handoff => $handoff, failed => 'denied' } ),
		qr/could not check for a handoff record at \Q$handoff\E beside the unseal keys at \Q$keys\E, because the vault denied the read$/, 'handoff check denied' );
	like( $why->( { none => 'handoff_unchecked', path => $keys, handoff => $handoff, failed => 'failed' } ),
		qr/because the check did not finish$/, 'handoff check unfinished' );
	like( $why->( { none => 'cluster_unknown' } ), qr/cannot tell whether the deploying vault is this OpenBAO/, 'cluster unknown' );
	like( $why->( { none => 'unreadable', path => $keys, failed => 'denied' } ),
		qr/could not read the unseal keys at \Q$keys\E, because the vault denied the read$/, 'read denied' );
	like( $why->( { none => 'unreadable', path => $keys, failed => 'failed' } ), qr/because the read did not finish$/, 'read unfinished' );
	like( $why->( { none => 'absent', path => $keys } ), qr/the deploying vault holds none at \Q$keys\E$/, 'absent' );
	like( $why->( { none => 'handoff_only', path => $keys, handoff => $handoff } ),
		qr/^used no unseal key, because the deploying vault holds no unseal keys at \Q$keys\E, only a handoff record at \Q$handoff\E, .*params\.seal_holders is not set/,
		'handoff record alone' );
	like( $why->( { none => 'unusable', path => $keys } ), qr/the copy at \Q$keys\E holds no usable key$/, 'unusable' );
	like( $why->( { none => 'no_vault' } ), qr/could not reach the deploying vault$/, 'no deploying vault' );
	like( $why->( {} ), qr/^used no unseal key, as described above$/, 'anything else' );
};

done_testing;
