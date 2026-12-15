#!/usr/bin/env perl
# Unit-level coverage for hooks/addon-unseal~u.pm.
#
# The unseal addon used to run `safe -T <env> unseal` against the single env
# target, which only reaches one node (typically the leader). In a 3-voter
# Raft HA cluster each node keeps its own sealed barrier, so after a rolling
# redeploy the other nodes stay sealed. This drives the per-node discovery,
# per-node seal-status check, and per-node unseal helpers directly against a
# minimal mock $self, mirroring t/addon_init.t and t/post_deploy_init_class.t.
#
# It also asserts the hard security constraint from the addon's own
# comments: an unseal key VALUE must never appear as a `run()` argv element -
# it may only travel via the `stdin` option (a real pipe, never a file).
#
# Requires the real genesis Perl library on GENESIS_LIB or ~/.genesis/lib,
# same as the hook itself expects (see its "Only needed for development"
# BEGIN block).

use v5.20;
use warnings;
use FindBin;
use Test::More;
use JSON::PP;
use Digest::SHA ();
use lib "$FindBin::Bin/lib";
use FakeSafe;

require "$FindBin::Bin/../hooks/addon-unseal~u.pm";

# perform() waits for an active node after unsealing; keep that wait from
# polling in suites that do not stub sys/health.
$ENV{OPENBAO_ACTIVE_WAIT} = 0;
$ENV{OPENBAO_UNSEAL_WAIT} = 0;
$ENV{OPENBAO_JOIN_WAIT}   = 0;

# --- minimal mocks -----------------------------------------------------------

package MockBosh;
sub new { my ($c, %a) = @_; bless {%a}, $c }
sub execute {
	my ($self, @cmd) = @_;
	return $self->{on_execute}->(@cmd) if $self->{on_execute};
	return ( undef, 1, 'no on_execute stub configured' );
}

package MockEnv;
sub new { my ($c, %a) = @_; bless {%a}, $c }
sub name { $_[0]->{name} }
sub bosh { $_[0]->{bosh} }
sub secrets_base { '/secret/lab/openbao/' }

package MockVault;
sub new { my ($c, %a) = @_; bless { url => 'https://10.99.0.10:8200', %a }, $c }
sub url { $_[0]->{url} }
sub name { $_[0]->{name} }
sub get {
	my ($self, $path) = @_;
	push @{ $self->{reads} }, $path;
	die "vault unreachable\n" if $self->{fail};
	return $self->{data} // {};
}
sub has {
	my ($self, $path) = @_;
	push @{ $self->{checks} }, $path;
	return 1 if $self->{handoff} && $path eq '/secret/lab/openbao/vault/seal/handoff';
	return 1 if $self->{mounted} && $path eq '/secret/lab/openbao/vault/seal/secret-mount';
	return 0;
}
# The strict reader.  For the secret-mount record, mounted holds the
# record, or 1 for one written by this kit for the cluster with id
# cluster-a.  For the backup keys it answers what get does, and dies when
# the vault is unreachable, as Service::Vault does.
sub read_flattened_secret {
	my ($self, $path) = @_;
	if ($path eq '/secret/lab/openbao/vault/seal/keys') {
		push @{ $self->{reads} }, $path;
		die "vault unreachable\n" if $self->{fail};
		return $self->{data} && %{ $self->{data} } ? $self->{data} : undef;
	}
	push @{ $self->{checks} }, $path;
	if ( $path eq '/secret/lab/openbao/vault/seal/handoff' ) {
		die "safe exited 1: !! Code: 403. Errors:\n* permission denied\n" if $self->{deny_handoff};
		return $self->{handoff} ? { share1 => 'CIPHERTEXT', threshold => 2, shares => 3 } : undef;
	}
	return undef unless $path eq '/secret/lab/openbao/vault/seal/secret-mount' && $self->{mounted};
	return ref( $self->{mounted} ) ? $self->{mounted} : { mounted_by => 'openbao unseal', cluster_id => 'cluster-a' };
}
sub set_path {
	my ($self, $path, $data) = @_;
	push @{ $self->{writes} }, [ $path, $data ];
	return $data;
}

package MockTarget;
sub new { bless { url => $_[1] }, $_[0] }
sub url { $_[0]{url} }

package main;

sub build_self {
	my (%opts) = @_;
	my $env = MockEnv->new(
		name => $opts{name} // 'lab-openbao',
		bosh => $opts{bosh} // MockBosh->new,
	);
	return bless {
		env_obj   => $env,
		vault_obj => $opts{vault} // MockVault->new,
		( exists $opts{seal_keys} ? ( seal_keys => $opts{seal_keys} ) : () ),
	}, 'Genesis::Hook::Addon::Openbao::Unseal';
}

{
	no strict 'refs';
	no warnings 'redefine', 'once';
	*Genesis::Hook::Addon::Openbao::Unseal::env   = sub { $_[0]->{env_obj} };
	*Genesis::Hook::Addon::Openbao::Unseal::vault = sub { $_[0]->{vault_obj} };
	# Keep the tests off the real ~/.saferc.
	*Service::Vault::find_by_target = sub { return () };
	# Keep the tests off real DNS: no name resolves.
	*Genesis::Hook::_seal_custody::Openbao::_lookup_name = sub { return () };
}

my $NODES = [ { index => 0, ip => '10.0.20.5' } ];

# Installs a `run()` stub that records every call (opts + args separately, so
# tests can assert on argv without being fooled by stdin content), and
# dispatches to a caller-supplied responder keyed off the joined args.
sub install_run {
	my ($responder) = @_;
	my @calls;
	no strict 'refs';
	no warnings 'redefine', 'once';
	*Genesis::Hook::Addon::Openbao::Unseal::run = sub {
		my $opts = ( ref( $_[0] ) eq 'HASH' ) ? shift : {};
		my @args = @_;
		my $cmd  = join( ' ', @args );
		push @calls, { opts => $opts, args => [@args], cmd => $cmd };
		return $responder->( $cmd, $opts, @args );
	};
	return \@calls;
}

# raft_cluster - a Raft cluster behind a run() stub
#   nodes   { ip => { t, sealed, joined, join_polls, finish_polls, leader } }
# A node that has not joined answers seal-status with initialized false and
# t 0, as an OpenBAO follower does before its retry_join reaches the leader.
# It joins once some node is unsealed and it has answered join_polls more
# seal-status calls.  Each accepted key raises its progress.  A key that
# reaches the threshold of a leader unseals it at once, and one that
# reaches the threshold of a node that joined late answers sealed with the
# progress back at 0, as a Raft join does, and the node unseals after it
# has answered finish_polls more seal-status calls.  A key submitted after
# that starts a new round, and one submitted before the node joined is
# counted in early.
#
# Rounds behave as OpenBAO's do.  A node keeps the keys of its unfinished
# round, which round can preset as a leftover, and each round has its own
# nonce.  A key already in the round is ignored.  A key whose name starts
# with stale belongs to an earlier cluster, so a round that holds one fails
# as a whole at the threshold, and the node answers with an error and
# forgets the round.  A request with reset set discards the round of a
# sealed node, is refused by an unsealed one, and is refused by any node
# with refuse_reset set.  A node with reset_fails set times out on that
# many resets first.  resets counts the rounds a node discarded.
# Returns the cluster state and the run() calls.
sub raft_cluster {
	my (%nodes) = @_;
	my $rounds = 0;
	for my $n ( values %nodes ) {
		$n->{t} //= 3;
		$n->{sealed} //= 1;
		$n->{joined} //= 1;
		$n->{round} //= [];
		$n->{nonce} = @{ $n->{round} } ? 'round-' . ++$rounds : '';
		$n->{progress} = scalar @{ $n->{round} };
		$n->{submitted} = 0;
		$n->{resets} = 0;
	}
	my $calls = install_run( sub {
		my ( $cmd, $opts ) = @_;
		if ( $cmd =~ m{https://([\d.]+)/v1/sys/seal-status} ) {
			my $n = $nodes{$1} or return ( '', 7 );
			if ( !$n->{joined} && grep { !$_->{sealed} } values %nodes ) {
				$n->{joined} = 1 if ( $n->{join_polls} // 0 ) <= 0;
				$n->{join_polls}--;
			}
			if ( $n->{finishing} ) {
				$n->{sealed} = 0 if ( $n->{finish_polls} // 0 ) <= 0;
				$n->{finish_polls}--;
			}
			return ( JSON::PP::encode_json( {
				initialized => $n->{joined} ? JSON::PP::true : JSON::PP::false,
				sealed      => $n->{sealed} ? JSON::PP::true : JSON::PP::false,
				t           => $n->{joined} ? $n->{t} : 0,
				progress    => $n->{progress},
				nonce       => $n->{nonce},
			} ), 0 );
		}
		if ( $cmd =~ m{https://([\d.]+)/v1/sys/unseal} ) {
			my $n = $nodes{$1} or return ( '', 7 );
			my $body = eval { JSON::PP::decode_json( $opts->{stdin} // '' ) } // {};
			my $answer = sub {
				return ( JSON::PP::encode_json( {
					sealed   => $n->{sealed} ? JSON::PP::true : JSON::PP::false,
					t        => $n->{t},
					progress => $n->{progress},
					nonce    => $n->{nonce},
				} ), 0 );
			};
			if ( $body->{reset} ) {
				return ( '{"errors":["vault is unsealed"]}', 0 ) unless $n->{sealed};
				return ( '{"errors":["reset refused"]}', 0 ) if $n->{refuse_reset};
				return ( '', 28 ) if ( $n->{reset_fails} // 0 ) > 0 && $n->{reset_fails}--;
				$n->{resets}++ if @{ $n->{round} };
				@{ $n->{round} } = ();
				$n->{progress} = 0;
				$n->{nonce} = '';
				return $answer->();
			}
			$n->{submitted}++;
			unless ( $n->{joined} ) {
				$n->{early}++;
				return ( '{"errors":["Vault is not initialized"]}', 0 );
			}
			my $key = $body->{key} // '';
			return $answer->() if grep { $_ eq $key } @{ $n->{round} };
			$n->{nonce} = 'round-' . ++$rounds unless @{ $n->{round} };
			push @{ $n->{round} }, $key;
			$n->{progress} = scalar @{ $n->{round} };
			if ( $n->{progress} >= $n->{t} ) {
				my $stale = grep { /^stale/i } @{ $n->{round} };
				@{ $n->{round} } = ();
				$n->{progress} = 0;
				$n->{nonce} = '';
				return ( '{"errors":["unseal failed, invalid key"]}', 0 ) if $stale;
				if ( $n->{leader} ) { $n->{sealed} = 0 } else { $n->{finishing} = 1 }
			}
			return $answer->();
		}
		return ( '', 0 );
	} );
	return ( \%nodes, $calls );
}

# resets_sent - how many reset requests the run() calls hold
sub resets_sent {
	my ($calls) = @_;
	return scalar grep { ( $_->{opts}{stdin} // '' ) =~ /"reset"/ } @$calls;
}

# leaked - how many argv elements, reset bodies, and lines said carry one of
# the keys.  A failure reports the count and never names a key.
sub leaked {
	my ( $calls, $said, @keys ) = @_;
	my @text = (
		( map { @{ $_->{args} } } @$calls ),
		( map { $_->{opts}{stdin} } grep { ( $_->{opts}{stdin} // '' ) =~ /"reset"/ } @$calls ),
		@{ $said // [] },
	);
	return scalar grep { my $t = $_; grep { index( $t, $_ ) >= 0 } @keys } @text;
}

# stub_pause - count the seconds the addon would sleep, without sleeping
sub stub_pause {
	my $slept = 0;
	no strict 'refs';
	no warnings 'redefine', 'once';
	*Genesis::Hook::Addon::Openbao::Unseal::_pause = sub { $slept += $_[1] };
	return \$slept;
}

# --- _short_ip ----------------------------------------------------------------

subtest '_short_ip renders the last two octets' => sub {
	is( Genesis::Hook::Addon::Openbao::Unseal::_short_ip('10.0.20.5'), '.20.5', 'formats a normal IPv4' );
	is( Genesis::Hook::Addon::Openbao::Unseal::_short_ip('not-an-ip'), 'not-an-ip', 'passes through non-IPv4 unchanged' );
};

# --- _discover_nodes -----------------------------------------------------------

subtest '_discover_nodes enumerates instances via BOSH' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub {
		return (
			{
				Tables => [
					{
						Rows => [
							{ ips => '10.0.20.5' },
							{ ips => '10.0.24.5' },
							{ ips => '10.0.28.5' },
						]
					}
				]
			},
			0
		);
	};

	my $self  = build_self();
	my $nodes = $self->_discover_nodes;

	is( scalar @$nodes, 3, 'discovers all three nodes' );
	is_deeply(
		$nodes,
		[ { index => 0, ip => '10.0.20.5' }, { index => 1, ip => '10.0.24.5' }, { index => 2, ip => '10.0.28.5' } ],
		'indexes nodes 0-based in BOSH row order'
	);
};

subtest '_discover_nodes returns undef when BOSH is unavailable' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub { return ( undef, 1 ) };

	my $self = build_self();
	is( $self->_discover_nodes, undef, 'reports no nodes rather than dying' );
};

subtest '_discover_nodes returns undef when there are no rows' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub {
		return ( { Tables => [ { Rows => [] } ] }, 0 );
	};

	my $self = build_self();
	is( $self->_discover_nodes, undef, 'treats an empty instance list as unavailable' );
};

# --- _node_sealed ---------------------------------------------------------------

subtest '_node_sealed parses seal-status responses' => sub {
	my $self = build_self();

	my $calls = install_run( sub {
		my ($cmd) = @_;
		return ( '{"sealed":true}', 0 )  if $cmd =~ /10\.0\.20\.5/;
		return ( '{"sealed":false}', 0 ) if $cmd =~ /10\.0\.24\.5/;
		return ( '', 7 )                 if $cmd =~ /10\.0\.28\.5/;    # unreachable
		return ( 'not json', 0 )         if $cmd =~ /10\.0\.32\.5/;    # malformed
		return ( '', 0 );
	} );

	is( $self->_node_sealed('10.0.20.5'), 1,     'reports sealed true' );
	is( $self->_node_sealed('10.0.24.5'), 0,     'reports sealed false' );
	is( $self->_node_sealed('10.0.28.5'), undef, 'reports undef when unreachable' );
	is( $self->_node_sealed('10.0.32.5'), undef, 'reports undef on unparsable response' );

	ok( ( grep { $_->{cmd} =~ m{sys/seal-status} } @$calls ), 'hits the node-local seal-status endpoint' );
};

# --- _submit_unseal_key: the hard security constraint ---------------------------

subtest '_submit_unseal_key never puts the key value in argv - only in stdin' => sub {
	my $self      = build_self();
	my $secret_key = 'TOTALLY-SECRET-UNSEAL-KEY-VALUE';

	my $calls = install_run( sub {
		my ( $cmd, $opts ) = @_;
		return ( '{"sealed":false}', 0 ) if $cmd =~ m{sys/unseal};
		return ( '', 1 );
	} );

	my $result = $self->_submit_unseal_key( '10.0.20.5', $secret_key );
	is( $result, 0, 'reports the node as unsealed after the key is accepted' );

	is( scalar @$calls, 1, 'made exactly one run() call' );

	for my $call (@$calls) {
		for my $arg ( @{ $call->{args} } ) {
			unlike( $arg, qr/\Q$secret_key\E/, "argv element '$arg' does not contain the key value" );
		}
		unlike( $call->{cmd}, qr/\Q$secret_key\E/, 'joined argv does not contain the key value' );
	}

	like( $calls->[0]{opts}{stdin}, qr/\Q$secret_key\E/, 'the key value travels only via the stdin option' );
	ok( ( grep { $_ eq '--data-binary' } @{ $calls->[0]{args} } ), 'posts the stdin body via --data-binary @-' );
	ok( ( grep { $_ eq '@-' } @{ $calls->[0]{args} } ), 'reads the POST body from stdin, not a file' );
};

subtest '_submit_unseal_key reports undef on request failure' => sub {
	my $self = build_self();
	install_run( sub { return ( '', 22 ) } );

	is( $self->_submit_unseal_key( '10.0.20.5', 'some-key' ), undef, 'undef on non-zero exit' );
};

# --- _submit_keys_to_node --------------------------------------------------------

subtest '_submit_keys_to_node stops once the node reports unsealed' => sub {
	my $self = build_self();

	my $calls = install_run( sub {
		my ($cmd) = @_;
		return ( '{"sealed":true}',  0 ) if $cmd =~ m{sys/unseal};    # every submitted key still sealed until 3rd
		return ( '{"sealed":false}', 0 ) if $cmd =~ m{sys/seal-status};
		return ( '', 0 );
	} );

	# Override just the unseal submission to unseal on key 3, so we can prove
	# the loop stops early rather than submitting all keys regardless.
	my $submit_calls = 0;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::_unseal_request = sub {
		my ( $self, $ip, $key ) = @_;
		$submit_calls++;
		return { sealed => $submit_calls >= 3 ? 0 : 1 };    # sealed until the 3rd key
	};

	my $keys = [ 'key-one', 'key-two', 'key-three', 'key-four', 'key-five' ];
	my $ok   = $self->_submit_keys_to_node( '10.0.20.5', $keys );

	is( $ok, 1, 'reports success' );
	is( $submit_calls, 3, 'stops submitting keys as soon as the node unseals' );
};

subtest '_submit_keys_to_node reports failure when keys are exhausted' => sub {
	my $self = build_self();

	install_run( sub {
		my ($cmd) = @_;
		return ( '{"sealed":true}', 0 ) if $cmd =~ m{sys/seal-status};
		return ( '', 0 );
	} );

	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::_unseal_request = sub { return { sealed => 1 } };    # always still sealed

	is( $self->_submit_keys_to_node( '10.0.20.5', [ 'k1', 'k2' ] ), 0, 'reports failure' );
};

subtest '_submit_keys_to_node waits for a joining node that is finishing its unseal' => sub {
	local $ENV{OPENBAO_UNSEAL_WAIT} = 30;
	my $slept = stub_pause();
	my ($nodes) = raft_cluster(
		'10.0.20.5' => { sealed => 0, leader => 1 },
		'10.0.24.5' => { finish_polls => 4 },
	);
	my $self = build_self();

	is( $self->_submit_keys_to_node( '10.0.24.5', [ 'k1', 'k2', 'k3', 'k4', 'k5' ] ), 1, 'reports the node unsealed' );
	is( $nodes->{'10.0.24.5'}{submitted}, 3, 'stops at the key that completes the round' );
	is( $nodes->{'10.0.24.5'}{progress},  0, 'starts no new round' );
	ok( $$slept > 0 && $$slept <= 30, 'waits within the bound' );
};

subtest '_submit_keys_to_node gives up on a finishing node after the bound' => sub {
	local $ENV{OPENBAO_UNSEAL_WAIT} = 12;
	my $slept = stub_pause();
	raft_cluster(
		'10.0.20.5' => { sealed => 0, leader => 1 },
		'10.0.24.5' => { finish_polls => 1000 },
	);
	my $self = build_self();

	is( $self->_submit_keys_to_node( '10.0.24.5', [ 'k1', 'k2', 'k3' ] ), 0, 'reports failure' );
	is( $$slept, 12, 'waits no longer than OPENBAO_UNSEAL_WAIT' );
};

subtest '_submit_keys_to_node does not wait when the keys fall short' => sub {
	local $ENV{OPENBAO_UNSEAL_WAIT} = 30;
	my $slept = stub_pause();
	raft_cluster( '10.0.20.5' => { t => 3, leader => 1 } );
	my $self = build_self();

	is( $self->_submit_keys_to_node( '10.0.20.5', [ 'k1', 'k2' ] ), 0, 'reports failure' );
	is( $$slept, 0, 'never waits' );
};

subtest '_unseal_node reports a joining node unsealed, not failed' => sub {
	local $ENV{OPENBAO_UNSEAL_WAIT} = 30;
	stub_pause();
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	raft_cluster(
		'10.0.20.5' => { sealed => 0, leader => 1 },
		'10.0.24.5' => { finish_polls => 3 },
	);
	my $self = build_self();
	$self->{allow_prompts} = 0;

	my $r = $self->_unseal_node( { index => 1, ip => '10.0.24.5' }, [ 'k1', 'k2', 'k3' ] );
	is( $r->{unsealed}, 1, 'reports it unsealed' );
	ok( !( grep {/automatic unseal failed/} @said ), 'never says the automatic unseal failed' );
};

# --- unseal rounds ----------------------------------------------------------------
# A node keeps the keys of an unfinished round, and a round that holds a
# stale key fails as a whole once a key completes the threshold.  These
# cover the round each set of keys finds on a node and leaves behind.

my @STALE = map {"staleunsealkey$_"} 1 .. 5;
my @GOOD  = map {"goodunsealkey$_"} 1 .. 3;

subtest '_submit_keys_to_node discards a leftover round before its keys' => sub {
	my ( $nodes, $calls ) = raft_cluster( '10.0.20.5' => { leader => 1, round => [ @STALE[ 0, 1 ] ] } );
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my $self = build_self();

	is( $self->_submit_keys_to_node( '10.0.20.5', [@GOOD] ), 1, 'opens the node with exactly the threshold of good keys' );
	is( $nodes->{'10.0.20.5'}{resets}, 1, 'discards the leftover round' );
	is( $nodes->{'10.0.20.5'}{submitted}, 3, 'submits each key once' );
	is( leaked( $calls, \@said, @GOOD, @STALE ), 0, 'no key reaches argv, a reset body, or the output' );
};

subtest '_submit_keys_to_node leaves no partial round when its keys fail' => sub {
	my ( $nodes, $calls ) = raft_cluster( '10.0.20.5' => { leader => 1 } );
	my $self = build_self();

	is( $self->_submit_keys_to_node( '10.0.20.5', [@STALE] ), 0, 'reports failure' );
	is( $nodes->{'10.0.20.5'}{submitted}, 5, 'tries every key' );
	is( $nodes->{'10.0.20.5'}{progress}, 0, 'leaves no partial round on the node' );
	is( leaked( $calls, [], @STALE ), 0, 'no key reaches argv or a reset body' );
};

subtest '_submit_keys_to_node sends no reset to an unsealed node' => sub {
	my ( $nodes, $calls ) = raft_cluster( '10.0.20.5' => { leader => 1, sealed => 0 } );
	my $self = build_self();

	is( $self->_submit_keys_to_node( '10.0.20.5', [@GOOD] ), 1, 'reports the node unsealed' );
	is( resets_sent($calls), 0, 'sends no reset' );
};

subtest '_submit_keys_to_node never resets a node that is finishing its round' => sub {
	local $ENV{OPENBAO_UNSEAL_WAIT} = 12;
	stub_pause();
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub {''};
	my ( $nodes, $calls ) = raft_cluster(
		'10.0.20.5' => { sealed => 0, leader => 1 },
		'10.0.24.5' => { finish_polls => 1000 },
	);
	my $self = build_self();
	$self->{allow_prompts} = 1;

	my $r = $self->_unseal_node( { index => 1, ip => '10.0.24.5' }, [@GOOD] );
	is( $r->{unsealed}, 0, 'reports the node still sealed after the bound' );
	is( $nodes->{'10.0.24.5'}{submitted}, 3, 'stops at the key that completes the round' );
	is( resets_sent($calls), 0, 'sends no reset to the finishing node, before or after the prompt' );
};

subtest '_submit_keys_to_node still tries its keys when the reset is refused' => sub {
	my ( $nodes, $calls ) = raft_cluster( '10.0.20.5' => { leader => 1, refuse_reset => 1, round => [ @STALE[ 0, 1 ] ] } );
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my $self = build_self();

	my $ok = eval { $self->_submit_keys_to_node( '10.0.20.5', [@GOOD] ) };
	is( $@, '', 'does not die' );
	ok( resets_sent($calls) >= 1, 'asked for the reset' );
	is( $nodes->{'10.0.20.5'}{submitted}, 3, 'still submits every key' );
	ok( ( grep {/could not discard/} @said ), 'says the round could not be discarded' );
	is( leaked( $calls, \@said, @GOOD, @STALE ), 0, 'no key reaches argv, a reset body, or the output' );
};

subtest '_reset_unseal_round keeps a round that someone else started' => sub {
	my ( $nodes, $calls ) = raft_cluster( '10.0.20.5' => { leader => 1, round => ['otherunsealkey1'] } );
	my $self = build_self();

	is( $self->_reset_unseal_round( '10.0.20.5', 'round-that-ended' ), 0, 'reports nothing discarded' );
	is( resets_sent($calls), 0, 'sends no reset' );
	is( $nodes->{'10.0.20.5'}{progress}, 1, 'keeps the other round' );
};

# seal_status_stub - one node behind a run() stub whose seal-status answer
# is the given document.  Keys are refused, and resets are counted.
sub seal_status_stub {
	my ($status) = @_;
	my %seen = ( resets => 0, keys => 0 );
	my $calls = install_run( sub {
		my ( $cmd, $opts ) = @_;
		return ( JSON::PP::encode_json($status), 0 ) if $cmd =~ m{sys/seal-status};
		if ( $cmd =~ m{sys/unseal} ) {
			if ( ( $opts->{stdin} // '' ) =~ /"reset"/ ) { $seen{resets}++; return ( '{"sealed":true,"progress":0}', 0 ) }
			$seen{keys}++;
			return ( '{"errors":["invalid key"]}', 0 );
		}
		return ( '', 0 );
	} );
	return ( \%seen, $calls );
}

subtest 'a progress that is not a whole number counts as unknown' => sub {
	my @warned;
	local $SIG{__WARN__} = sub { push @warned, @_ };
	my ($seen) = seal_status_stub( { sealed => JSON::PP::true, t => 3, progress => 'notanumber' } );
	my $self = build_self();

	is( $self->_reset_unseal_round('10.0.20.5'), 0, 'reports nothing discarded' );
	is( $seen->{resets}, 0, 'sends no reset' );
	is( Genesis::Hook::Addon::Openbao::Unseal::_round_completed( { sealed => JSON::PP::true, progress => 'notanumber' } ), 0,
		'does not read the answer as a completed round' );
	is( scalar(@warned), 0, 'Perl prints no warning' );
};

subtest 'a progress in digits other than ASCII counts as unknown' => sub {
	my @warned;
	local $SIG{__WARN__} = sub { push @warned, @_ };
	my $digit = "\x{0661}";    # ARABIC-INDIC DIGIT ONE
	my ($seen) = seal_status_stub( { sealed => JSON::PP::true, t => 3, progress => $digit } );
	my $self = build_self();

	is( $self->_reset_unseal_round('10.0.20.5'), 0, 'reports nothing discarded' );
	is( $seen->{resets}, 0, 'sends no reset' );
	is( Genesis::Hook::Addon::Openbao::Unseal::_round_completed( { sealed => JSON::PP::true, progress => "\x{0660}" } ), 0,
		'does not read the answer as a completed round' );
	is( scalar(@warned), 0, 'Perl prints no warning' );
};

subtest 'a threshold that is not a whole number is never printed' => sub {
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my ($seen) = seal_status_stub( { sealed => JSON::PP::true, t => { odd => 1 }, progress => 2 } );
	my $self = build_self();

	is( $self->_reset_unseal_round('10.0.20.5'), 1, 'still discards the round' );
	is( scalar( grep { /HASH\(|odd/ } @said ), 0, 'prints nothing from the threshold field' );
};

# one_node - a sealed node with threshold 3 behind a run() stub.  on_key
# answers each key, and may change the node's round, which the stub's
# seal-status and reset then report.  Returns the node and the run() calls.
sub one_node {
	my (%o) = @_;
	my $node = { progress => $o{progress} // 0, nonce => $o{nonce} // '', resets => 0, keys => 0 };
	my $calls = install_run( sub {
		my ( $cmd, $opts ) = @_;
		my $status = sub {
			return ( JSON::PP::encode_json( { sealed => JSON::PP::true, t => 3, progress => $node->{progress}, nonce => $node->{nonce} } ), 0 );
		};
		return $o{on_status} ? $o{on_status}->( $node, $status ) : $status->() if $cmd =~ m{sys/seal-status};
		if ( $cmd =~ m{sys/unseal} ) {
			if ( ( $opts->{stdin} // '' ) =~ /"reset"/ ) {
				return $o{on_reset}->($node) if $o{on_reset};
				$node->{resets}++;
				@$node{qw(progress nonce)} = ( 0, '' );
				return $status->();
			}
			$node->{keys}++;
			return $o{on_key}->( $node, $status );
		}
		return ( '', 0 );
	} );
	return ( $node, $calls );
}

subtest '_submit_keys_to_node keeps a round when no answer named one' => sub {
	# Every key times out, and another holder starts a round meanwhile.
	my ( $node, $calls ) = one_node( on_key => sub {
		my ($n) = @_;
		@$n{qw(progress nonce)} = ( 1, 'another-holders-round' );
		return ( '', 28 );
	} );
	my $self = build_self();

	is( $self->_submit_keys_to_node( '10.0.20.5', [@GOOD] ), 0, 'reports failure' );
	is( $node->{keys}, 3, 'tries every key' );
	is( $node->{resets}, 0, 'sends no reset after the keys' );
	is( $node->{progress}, 1, 'keeps the other round' );
};

subtest '_submit_keys_to_node keeps a round started after its last key' => sub {
	# The kit's two keys go into its round, and before the closing status
	# read another holder replaces that round with one of their own.
	my $swapped = 0;
	my ( $node, $calls ) = one_node(
		on_key => sub {
			my ( $n, $status ) = @_;
			@$n{qw(progress nonce)} = ( $n->{progress} + 1, 'the-kits-round' );
			return $status->();
		},
		on_status => sub {
			my ( $n, $status ) = @_;
			@$n{qw(progress nonce)} = ( 1, 'another-holders-round' ) if $n->{keys} == 2 && !$swapped++;
			return $status->();
		},
	);
	my $self = build_self();

	is( $self->_submit_keys_to_node( '10.0.20.5', [ @GOOD[ 0, 1 ] ] ), 0, 'reports failure' );
	is( $node->{resets}, 0, 'sends no reset' );
	is( $node->{nonce}, 'another-holders-round', 'keeps the other round' );
};

subtest '_reset_unseal_round sends no reset to a node that says it is unsealed' => sub {
	my ($seen) = seal_status_stub( { sealed => JSON::PP::false, t => 3, progress => 2 } );
	my $self = build_self();

	is( $self->_reset_unseal_round('10.0.20.5'), 0, 'reports nothing discarded' );
	is( $seen->{resets}, 0, 'sends no reset' );
};

for my $case (
	[ 'times out',              sub { return ( '', 28 ) } ],
	[ 'answers with no JSON',   sub { return ( '<html>resetbodytext</html>', 0 ) } ],
) {
	my ( $how, $answer ) = @$case;
	subtest "_submit_keys_to_node still tries its keys when the reset $how" => sub {
		my @said;
		no strict 'refs';
		no warnings 'redefine', 'once';
		local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
		my ( $node, $calls ) = one_node(
			progress => 2,
			nonce    => 'a-leftover-round',
			on_reset => $answer,
			on_key   => sub { return ( '{"errors":["invalid key"]}', 0 ) },
		);
		my $self = build_self();

		is( eval { $self->_submit_keys_to_node( '10.0.20.5', [@GOOD] ) }, 0, 'reports failure without dying' );
		is( $node->{keys}, 3, 'still submits every key' );
		ok( ( grep {/could not discard/} @said ), 'says the round could not be discarded' );
		is( scalar( grep {/resetbodytext|html/} @said ), 0, 'prints nothing from the answer' );
		is( leaked( $calls, \@said, @GOOD ), 0, 'no key reaches argv, a reset body, or the output' );
	};
}

subtest '_submit_keys_to_node still tries its keys when the seal status cannot be read' => sub {
	my ( $node, $calls ) = one_node(
		on_status => sub { return ( '', 7 ) },
		on_key    => sub { return ( '{"errors":["invalid key"]}', 0 ) },
	);
	my $self = build_self();

	is( $self->_submit_keys_to_node( '10.0.20.5', [@GOOD] ), 0, 'reports failure' );
	is( $node->{keys}, 3, 'still submits every key' );
	is( resets_sent($calls), 0, 'sends no reset' );
};

subtest 'a progress sent as a JSON boolean counts as unknown' => sub {
	my ($seen) = seal_status_stub( { sealed => JSON::PP::true, t => 3, progress => JSON::PP::true } );
	my $self = build_self();

	is( $self->_reset_unseal_round('10.0.20.5'), 0, 'reports nothing discarded' );
	is( $seen->{resets}, 0, 'sends no reset' );
};

subtest '_reset_unseal_round counts a reset answer without a progress as a failure' => sub {
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	one_node( progress => 2, nonce => 'a-leftover-round', on_reset => sub { return ( '{"sealed":true}', 0 ) } );
	my $self = build_self();

	is( $self->_reset_unseal_round('10.0.20.5'), 0, 'reports nothing discarded' );
	ok( ( grep {/could not discard/} @said ), 'says the round could not be discarded' );
};

# --- _manual_unseal_node ---------------------------------------------------------

subtest '_manual_unseal_node prompts and submits keys to the node itself' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	my $self    = build_self();
	my $sealed  = 1;
	my @prompts = ( 'TYPEDKEYONE', 'TYPEDKEYTWO' );
	my $asked   = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { $asked++; shift @prompts };

	my $calls = install_run( sub {
		my ( $cmd, $opts ) = @_;
		return ( JSON::PP::encode_json( { sealed => JSON::PP::true, t => 2 } ), 0 ) if $cmd =~ m{sys/seal-status};
		if ( $cmd =~ m{https://10\.0\.20\.5/v1/sys/unseal} ) {
			$sealed = 0 if $opts->{stdin} =~ /TYPEDKEYTWO/;
			return ( JSON::PP::encode_json( { sealed => $sealed ? JSON::PP::true : JSON::PP::false } ), 0 );
		}
		return ( '', 1 );
	} );

	is( $self->_manual_unseal_node( $self->env, '10.0.20.5' ), 1, 'reports success once the node reports unsealed' );
	is( $asked, 2, 'prompts once per key until the node opens' );
	ok( !( grep { $_->{cmd} =~ /safe/ } @$calls ), 'never touches the safe target' );
	ok( !( grep { $_->{cmd} =~ /TYPEDKEY/ } @$calls ), 'typed keys never appear in argv' );
};

subtest '_manual_unseal_node reports failure when the node cannot be read' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	my $asked = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { $asked++; '' };
	my $self = build_self();
	install_run( sub { return ( '', 1 ) } );    # seal-status unreachable

	is( $self->_manual_unseal_node( $self->env, '10.0.20.5' ), 0, 'reports failure' );
	is( $asked, 0, 'never prompts' );
};

subtest '_manual_unseal_node stops prompting once a joining node is finishing' => sub {
	local $ENV{OPENBAO_UNSEAL_WAIT} = 30;
	stub_pause();
	no strict 'refs';
	no warnings 'redefine', 'once';
	my $asked = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { $asked++; "TYPEDKEY$asked" };
	my ($nodes) = raft_cluster(
		'10.0.20.5' => { sealed => 0, leader => 1 },
		'10.0.24.5' => { finish_polls => 3 },
	);
	my $self = build_self();

	is( $self->_manual_unseal_node( $self->env, '10.0.24.5' ), 1, 'reports the node unsealed' );
	is( $asked, 3, 'asks for no key after the one that completes the round' );
	is( $nodes->{'10.0.24.5'}{progress}, 0, 'starts no new round' );
};

subtest '_manual_unseal_node continues a partial round and says so' => sub {
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my $asked = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { $asked++; "typedunsealkey$asked" };
	my ( $nodes, $calls ) = raft_cluster( '10.0.20.5' => { leader => 1, round => ['earlierholdershare'] } );
	my $self = build_self();

	is( $self->_manual_unseal_node( $self->env, '10.0.20.5' ), 1, 'opens the node' );
	is( $asked, 2, 'the typed keys add to the round the node holds' );
	is( resets_sent($calls), 0, 'sends no reset' );
	ok( ( grep {/holds 1 of 3 keys/} @said ), 'says how far the round is' );
	is( leaked( $calls, \@said, 'earlierholdershare', map {"typedunsealkey$_"} 1 .. 2 ), 0, 'no key reaches argv or the output' );
};

subtest '_manual_unseal_node keeps a typed round that falls short' => sub {
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my @typed = ( 'typedunsealkey1', 'typedunsealkey2', '' );
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { shift @typed };
	my ( $nodes, $calls ) = raft_cluster( '10.0.20.5' => { leader => 1 } );
	my $self = build_self();

	is( $self->_manual_unseal_node( $self->env, '10.0.20.5' ), 0, 'reports the node still sealed' );
	is( $nodes->{'10.0.20.5'}{progress}, 2, 'keeps the round for the next entry' );
	is( resets_sent($calls), 0, 'sends no reset' );
	ok( ( grep {/1 more/} @said ), 'says how many more keys open it' );
};

subtest '_manual_unseal_node reports a node that opened although its answers were lost' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	my @typed = ( 'typedunsealkey1', '' );
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { shift @typed };
	# The typed key's answer is lost, and the node is open by the time the
	# prompts end, as when another holder finishes the round meanwhile.
	one_node(
		on_key    => sub { return ( '', 28 ) },
		on_status => sub {
			my ( $n, $status ) = @_;
			return $n->{keys} ? ( '{"sealed":false,"t":3,"progress":0}', 0 ) : $status->();
		},
	);
	my $self = build_self();

	is( $self->_manual_unseal_node( $self->env, '10.0.20.5' ), 1, 'reports the node unsealed' );
};

subtest '_manual_unseal_node says a failed round is gone and every share is needed again' => sub {
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my @typed = ( 'goodholdershare3', '' );
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { shift @typed };
	# An earlier run kept a wrong share and a good one.
	my ($nodes) = raft_cluster( '10.0.20.5' => { leader => 1, round => [ 'staleholdershare1', 'goodholdershare2' ] } );
	my $self = build_self();

	is( $self->_manual_unseal_node( $self->env, '10.0.20.5' ), 0, 'reports the node still sealed' );
	is( $nodes->{'10.0.20.5'}{progress}, 0, 'the node discarded the round' );
	ok( ( grep {/discarded the round/} @said ), 'says the round is discarded' );
	ok( ( grep {/every holder must enter a share again/} @said ), 'says every holder must enter a share again' );
	ok( !( grep {/rejected that key/} @said ), 'does not blame the key that filled the round' );
};

subtest '_manual_unseal_node blames no round when a lost answer leaves it in place' => sub {
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my @typed = ( 'typedunsealkey1', '' );
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { shift @typed };
	one_node( progress => 2, nonce => 'a-holders-round', on_key => sub { return ( '', 28 ) } );
	my $self = build_self();

	is( $self->_manual_unseal_node( $self->env, '10.0.20.5' ), 0, 'reports the node still sealed' );
	ok( ( grep {/rejected that key or did not answer/} @said ), 'says the key was rejected or not answered' );
	ok( !( grep {/discarded the round/} @said ), 'does not say the round is gone' );
};

# prompt_line - the line that asks for keys, for a node whose seal-status
# says the given progress, when the operator enters nothing
sub prompt_line {
	my (%status) = @_;
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub {''};
	seal_status_stub( { sealed => JSON::PP::true, t => 3, %status } );
	my $self = build_self();
	$self->_manual_unseal_node( $self->env, '10.0.20.5' );
	my ($line) = grep {/Enter the unseal keys/} @said;
	return $line // '';
}

subtest '_manual_unseal_node asks for the keys a partial round still needs' => sub {
	like( prompt_line( progress => 1 ), qr/\(2 more needed, input is hidden\)/, 'gives the number still needed' );
	like( prompt_line( progress => 0 ), qr/\(3 needed, input is hidden\)/, 'gives the threshold when there is no round' );
	like( prompt_line( progress => 'notanumber' ), qr/\(3 needed, input is hidden\)/, 'gives the threshold when the progress is unknown' );
};

# --- the kit's own round at the prompt -------------------------------------------
# When the reset after the kit's own failed keys does not go through, the
# prompt tries it once more, matched to the round those keys went into.

# kit_round_prompt - stale stored keys fail on one node, then the prompt runs
sub kit_round_prompt {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	my @said;
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my @typed = @{ $o{typed} // [] };
	my $asked = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { $asked++; shift(@typed) // '' };
	my ( $nodes, $calls ) = raft_cluster( '10.0.20.5' => { leader => 1, reset_fails => $o{reset_fails} } );
	my $self = build_self();
	$self->{allow_prompts} = 1;
	is( $self->_submit_keys_to_node( '10.0.20.5', [ @STALE[ 0, 1 ] ] ), 0, 'the stored keys fail' );
	$o{between}->( $nodes->{'10.0.20.5'} ) if $o{between};
	my $before = resets_sent($calls);
	my $opened = $self->_manual_unseal_node( $self->env, '10.0.20.5' );
	return { opened => $opened, node => $nodes->{'10.0.20.5'}, calls => $calls, said => \@said, asked => $asked,
		resets_at_prompt => resets_sent($calls) - $before };
}

subtest '_manual_unseal_node retries the reset of the kit round it left' => sub {
	my $r = kit_round_prompt( reset_fails => 1, typed => [@GOOD] );
	is( $r->{resets_at_prompt}, 1, 'tries the reset again at the prompt' );
	is( $r->{opened}, 1, 'opens the node' );
	is( $r->{asked}, 3, 'needs exactly the threshold of typed keys' );
	ok( !( grep {/earlier entry/} @{ $r->{said} } ), 'never calls the round an earlier entry' );
	is( leaked( $r->{calls}, $r->{said}, @GOOD, @STALE ), 0, 'no key reaches argv, a reset body, or the output' );
};

subtest '_manual_unseal_node names the kit round it could not discard' => sub {
	my $r = kit_round_prompt( reset_fails => 2 );
	is( $r->{resets_at_prompt}, 1, 'tries the reset again at the prompt' );
	is( $r->{node}{progress}, 2, 'the round is still there' );
	ok( ( grep {/keys this run sent/} @{ $r->{said} } ), 'says the round holds keys this run sent' );
	ok( !( grep {/earlier entry/} @{ $r->{said} } ), 'never calls the round an earlier entry' );
};

subtest '_manual_unseal_node leaves a round that replaced the kit round' => sub {
	my $r = kit_round_prompt(
		reset_fails => 1,
		between     => sub {
			my ($n) = @_;
			@$n{qw(round progress nonce)} = ( ['otherholdershare'], 1, 'another-holders-round' );
		},
	);
	is( $r->{resets_at_prompt}, 0, 'sends no reset at the prompt' );
	is( $r->{node}{progress}, 1, 'keeps the other round' );
	ok( ( grep {/earlier entry/} @{ $r->{said} } ), 'calls it an earlier entry' );
};

subtest '_manual_unseal_node sends no reset when the kit round was never named' => sub {
	my @said;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub {''};
	# The node records each stored key, and every answer is lost.
	my ( $node, $calls ) = one_node( on_key => sub {
		my ($n) = @_;
		@$n{qw(progress nonce)} = ( $n->{progress} + 1, 'the-kits-round' );
		return ( '', 28 );
	} );
	my $self = build_self();
	is( $self->_submit_keys_to_node( '10.0.20.5', [ @STALE[ 0, 1 ] ] ), 0, 'the stored keys fail' );
	$self->_manual_unseal_node( $self->env, '10.0.20.5' );

	is( resets_sent($calls), 0, 'sends no reset' );
	ok( ( grep {/may hold keys this run sent/} @said ), 'says the round may hold keys this run sent' );
	ok( !( grep {/earlier entry/} @said ), 'never calls the round an earlier entry' );
};

# --- _unseal_node: per-node orchestration ----------------------------------------

subtest '_unseal_node skips an already-unsealed node' => sub {
	my $self = build_self();
	install_run( sub { return ( '{"sealed":false}', 0 ) } );

	my $result = $self->_unseal_node( { index => 1, ip => '10.0.24.5' }, [] );

	is( $result->{unsealed}, 1,                    'reports unsealed' );
	is( $result->{message},  'already unsealed', 'is idempotent - no unseal attempted' );
};

subtest '_unseal_node falls back to manual prompt when no stored keys are available' => sub {
	my $self = build_self();

	# _node_sealed and _manual_unseal_node are stubbed directly below, so
	# no run() calls are expected on this path - not even installing a
	# run() stub proves that.
	no strict 'refs';
	no warnings 'redefine', 'once';
	my $manual_called = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::_node_sealed = sub {
		my ( $self, $ip ) = @_;
		return $manual_called ? 0 : 1;
	};
	local *Genesis::Hook::Addon::Openbao::Unseal::_manual_unseal_node = sub {
		$manual_called++;
		return 1;
	};

	my $result = $self->_unseal_node( { index => 2, ip => '10.0.28.5' }, [] );

	is( $manual_called, 1,              'invoked the manual fallback' );
	is( $result->{unsealed}, 1,         'reports unsealed' );
	is( $result->{message},  'unsealed manually', 'labels the result as manual' );
};

# --- perform(): full multi-node integration --------------------------------------

subtest 'perform unseals every sealed node and leaves unsealed nodes alone' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';

	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub {
		return (
			{
				Tables => [
					{
						Rows => [
							{ ips => '10.0.20.5' },    # already unsealed
							{ ips => '10.0.24.5' },    # sealed, unsealed via stored keys
							{ ips => '10.0.28.5' },    # sealed, unsealed via stored keys
						]
					}
				]
			},
			0
		);
	};

	# Format must satisfy the addon's own key validation (base64 characters
	# only, see seal_key_values in _seal_custody.pm), so use alphanumeric
	# placeholders here rather than the FAKE-UNSEAL-KEY-N style used
	# elsewhere in this file.
	my $secret_key_1 = 'FAKEUNSEALKEYVALUEONE';
	my $secret_key_2 = 'FAKEUNSEALKEYVALUETWO';
	my $secret_key_3 = 'FAKEUNSEALKEYVALUETHREE';
	my @secret_keys  = ( $secret_key_1, $secret_key_2, $secret_key_3 );

	my %sealed = ( '10.0.20.5' => 0, '10.0.24.5' => 1, '10.0.28.5' => 1 );

	my $calls = install_run( sub {
		my ( $cmd, $opts, @args ) = @_;

		# The cluster would answer with its own copy, and the addon must
		# never ask for it.
		return ( "key1: INCLUSTERKEY", 0 ) if $cmd =~ m{secret/vault/seal};

		if ( $cmd =~ m{https://([\d.]+)/v1/sys/seal-status} ) {
			my $ip = $1;
			return ( JSON::PP::encode_json( { sealed => ( $sealed{$ip} ? JSON::PP::true : JSON::PP::false ) } ), 0 );
		}

		if ( $cmd =~ m{https://([\d.]+)/v1/sys/unseal} ) {
			my $ip = $1;
			$sealed{$ip} = 0;    # a single stored key is enough to unseal in this fixture
			return ( JSON::PP::encode_json( { sealed => JSON::PP::false } ), 0 );
		}

		return ( '', 0 );
	} );

	my $vault  = MockVault->new( data => { key1 => $secret_key_1, key2 => $secret_key_2, key3 => $secret_key_3 } );
	my $self   = build_self( vault => $vault );
	my $result = $self->perform;

	is( $result, 1, 'perform reports success once every node is unsealed' );
	is_deeply( $vault->{reads}, ['/secret/lab/openbao/vault/seal/keys'], 'takes the keys from the deploying-vault backup' );
	ok( !( grep { $_->{cmd} =~ m{secret/vault/seal} } @$calls ), 'never asks the cluster for its copy' );
	is( $self->completed, 1, 'hook marks itself complete' );

	is( $sealed{'10.0.24.5'}, 0, 'node 1 ends up unsealed' );
	is( $sealed{'10.0.28.5'}, 0, 'node 2 ends up unsealed' );

	for my $secret ( $secret_key_1, $secret_key_2, $secret_key_3 ) {
		for my $call (@$calls) {
			for my $arg ( @{ $call->{args} } ) {
				unlike( $arg, qr/\Q$secret\E/, "argv element never carries a stored key value ($arg)" );
			}
		}
	}
};

# drive_join - run perform() over a Raft cluster listed in BOSH order
sub drive_join {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	my @order = @{ $o{order} };
	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub {
		return ( { Tables => [ { Rows => [ map { { ips => $_ } } @order ] } ] }, 0 );
	};
	my @said;
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my $asked = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { $asked++; "TYPEDKEY$asked" };
	my $slept = stub_pause();
	my ( $nodes, $calls ) = raft_cluster( %{ $o{nodes} } );
	my $self = build_self( vault => MockVault->new( data => $o{stored} // {} ), ( $o{keys} ? ( seal_keys => $o{keys} ) : () ) );
	$self->{allow_prompts} = $o{prompts} ? 1 : 0;
	my $result = $self->perform;
	return { result => $result, nodes => $nodes, calls => $calls, said => \@said, asked => $asked, slept => $$slept };
}

my %FRESH = (
	'10.0.20.5' => { joined => 0, join_polls => 2, finish_polls => 2 },
	'10.0.24.5' => { leader => 1 },
	'10.0.28.5' => { joined => 0, join_polls => 1, finish_polls => 1 },
);

subtest 'perform unseals the leader first and each follower once it joins' => sub {
	local $ENV{OPENBAO_JOIN_WAIT}   = 90;
	local $ENV{OPENBAO_UNSEAL_WAIT} = 30;
	my $r = drive_join( order => [ '10.0.20.5', '10.0.24.5', '10.0.28.5' ], nodes => { map { ( $_ => {%{ $FRESH{$_} }} ) } keys %FRESH },
		keys => [ 'HANDEDONE', 'HANDEDTWO', 'HANDEDTHREE' ] );
	is( $r->{result}, 1, 'reports every node unsealed in one run' );
	is( scalar( grep { $_->{sealed} } values %{ $r->{nodes} } ), 0, 'leaves no node sealed' );
	is( scalar( grep { $_->{early} } values %{ $r->{nodes} } ), 0, 'submits no key to a node before it joins' );
	ok( $r->{slept} <= 90 + 2 * 30, 'waits within its bounds' );
	my ($from) = grep { $r->{said}[$_] =~ /Unseal summary/ } 0 .. $#{ $r->{said} };
	my @order = map { /node (\d+) / ? $1 : () } @{ $r->{said} }[ $from + 1 .. $#{ $r->{said} } ];
	is_deeply( [ @order[ 0 .. 2 ] ], [ 0, 1, 2 ], 'summarizes the nodes in BOSH order' );
};

subtest 'perform prompts for a follower only once it joins' => sub {
	local $ENV{OPENBAO_JOIN_WAIT}   = 90;
	local $ENV{OPENBAO_UNSEAL_WAIT} = 30;
	my $r = drive_join( order => [ '10.0.20.5', '10.0.24.5', '10.0.28.5' ], nodes => { map { ( $_ => {%{ $FRESH{$_} }} ) } keys %FRESH },
		prompts => 1 );
	is( $r->{result}, 1, 'reports every node unsealed in one run' );
	is( scalar( grep { $_->{early} } values %{ $r->{nodes} } ), 0, 'submits no typed key to a node before it joins' );
	is( $r->{asked}, 9, 'asks for exactly the threshold of keys on each node' );
};

subtest 'perform does not wait for followers when no node is unsealed' => sub {
	local $ENV{OPENBAO_JOIN_WAIT} = 90;
	my $r = drive_join( order => [ '10.0.20.5', '10.0.24.5' ],
		nodes => { '10.0.20.5' => { joined => 0 }, '10.0.24.5' => { joined => 0 } }, keys => ['HANDEDONE'] );
	is( $r->{result}, 0, 'reports failure' );
	is( $r->{slept}, 0, 'never waits' );
	is( scalar( grep { $_->{submitted} } values %{ $r->{nodes} } ), 0, 'submits no key' );
	ok( ( grep {/not initialized/} @{ $r->{said} } ), 'says the nodes are not initialized' );
};

subtest 'perform gives up on a follower that never joins' => sub {
	local $ENV{OPENBAO_JOIN_WAIT} = 9;
	my $r = drive_join( order => [ '10.0.24.5', '10.0.28.5' ],
		nodes => { '10.0.24.5' => { leader => 1 }, '10.0.28.5' => { joined => 0, join_polls => 1000 } },
		keys  => [ 'HANDEDONE', 'HANDEDTWO', 'HANDEDTHREE' ] );
	is( $r->{result}, 0, 'reports failure' );
	is( $r->{nodes}{'10.0.24.5'}{sealed}, 0, 'still unseals the leader' );
	is( $r->{nodes}{'10.0.28.5'}{submitted}, 0, 'submits no key to the follower' );
	is( $r->{slept}, 9, 'waits no longer than OPENBAO_JOIN_WAIT' );
	ok( ( grep {/has not joined/} @{ $r->{said} } ), 'says the follower has not joined' );
};

my @THREE = ( '10.0.20.5', '10.0.24.5', '10.0.28.5' );

subtest 'perform leaves no partial round when the handed keys are stale' => sub {
	my $r = drive_join( order => [@THREE], nodes => { map { ( $_ => { leader => 1 } ) } @THREE }, keys => [@STALE] );
	is( $r->{result}, 0, 'reports failure' );
	is( scalar( grep { $_->{sealed} } values %{ $r->{nodes} } ), 3, 'leaves every node sealed' );
	is( scalar( grep { $_->{progress} } values %{ $r->{nodes} } ), 0, 'leaves no partial round on any node' );
	is( leaked( $r->{calls}, $r->{said}, @STALE ), 0, 'no key reaches argv, a reset body, or the output' );
};

subtest 'perform opens nodes that hold leftover rounds with handed keys' => sub {
	my $r = drive_join( order => [@THREE], nodes => { map { ( $_ => { leader => 1, round => [ @STALE[ 0, 1 ] ] } ) } @THREE },
		keys => [@GOOD] );
	is( $r->{result}, 1, 'reports every node unsealed' );
	is( scalar( grep { $_->{resets} } values %{ $r->{nodes} } ), 3, 'discards the leftover round on each node' );
	is( leaked( $r->{calls}, $r->{said}, @GOOD, @STALE ), 0, 'no key reaches argv, a reset body, or the output' );
};

subtest 'perform opens nodes with the threshold of typed keys after stale stored keys' => sub {
	my $r = drive_join( order => [@THREE], nodes => { map { ( $_ => { leader => 1 } ) } @THREE },
		stored => { map { ( "key$_" => $STALE[ $_ - 1 ] ) } 1 .. 5 }, prompts => 1 );
	is( $r->{result}, 1, 'reports every node unsealed' );
	is( $r->{asked}, 9, 'needs exactly the threshold of typed keys on each node' );
	is( scalar( grep { $_->{submitted} >= 5 } values %{ $r->{nodes} } ), 3, 'tried the stored keys on each node first' );
	is( leaked( $r->{calls}, $r->{said}, @STALE, map {"TYPEDKEY$_"} 1 .. 9 ), 0, 'no key reaches argv, a reset body, or the output' );
};

subtest 'perform adds up single shares typed in separate runs' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub {
		return ( { Tables => [ { Rows => [ map { { ips => $_ } } @THREE ] } ] }, 0 );
	};
	# Each node's prompt takes one share and then an empty line.
	my ( $share, $turn ) = ( '', 0 );
	my @said;
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub {
		my $f = shift // '';
		push @said, @_ ? sprintf( $f, @_ ) : $f;
		$turn = 0 if $said[-1] =~ /Enter the unseal keys/;
	};
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { $turn++ ? '' : $share };
	stub_pause();
	my ( $nodes, $calls ) = raft_cluster( map { ( $_ => { leader => 1 } ) } @THREE );

	my @results;
	for my $run ( 1 .. 3 ) {
		( $share, $turn ) = ( "holderunsealshare$run", 0 );
		my $self = build_self( vault => MockVault->new( data => {} ) );
		$self->{allow_prompts} = 1;
		push @results, $self->perform;
		is_deeply( [ map { $nodes->{$_}{progress} } @THREE ], [ ($run) x 3 ], "run $run leaves each node at progress $run" )
			if $run < 3;
	}
	is_deeply( \@results, [ 0, 0, 1 ], 'the third run opens the cluster' );
	is( scalar( grep { $_->{sealed} } values %$nodes ), 0, 'leaves no node sealed' );
	is( resets_sent($calls), 0, 'sends no reset' );
	is( leaked( $calls, \@said, map {"holderunsealshare$_"} 1 .. 3 ), 0, 'no share reaches argv or the output' );
};

# typed_run - one prompting perform() over the cluster, where each node's
# prompt takes the typed keys and then an empty line
sub typed_run {
	my ( $nodes_spec, $typed, %o ) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	my @ips = sort keys %$nodes_spec;
	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub {
		return ( { Tables => [ { Rows => [ map { { ips => $_ } } @ips ] } ] }, 0 );
	};
	my ( @said, @queue );
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub {
		my $f = shift // '';
		push @said, @_ ? sprintf( $f, @_ ) : $f;
		@queue = ( @$typed, '' ) if $said[-1] =~ /Enter the unseal keys/;
	};
	local *Genesis::Hook::Addon::Openbao::Unseal::prompt_for_password = sub { shift(@queue) // '' };
	stub_pause();
	my ( $nodes, $calls ) = $o{one_node} ? one_node( %{ $o{one_node} } ) : raft_cluster(%$nodes_spec);
	my $self = build_self( vault => MockVault->new( data => {} ) );
	$self->{allow_prompts} = 1;
	return { result => $self->perform, said => \@said, nodes => $nodes };
}

subtest 'perform reports a kept round as still sealed, not failed' => sub {
	my $r = typed_run( { map { ( $_ => { leader => 1 } ) } @THREE }, ['holderunsealshare1'] );
	my ($from) = grep { $r->{said}[$_] =~ /Unseal summary/ } 0 .. $#{ $r->{said} };
	my @summary = @{ $r->{said} }[ $from + 1 .. $#{ $r->{said} } ];
	is( $r->{result}, 0, 'still reports the cluster sealed' );
	is( scalar( grep {/node \d+ \S+: still sealed, 2 more keys open it/} @summary ), 3, 'says each node is still sealed and how many more keys open it' );
	is( scalar( grep {/fail/i} @summary ), 0, 'never says failed' );
	ok( ( grep {/3 of 3 node\(s\) remain sealed/} @summary ), 'the closing line still says the nodes remain sealed' );
};

subtest 'perform says one more key when a kept round needs one' => sub {
	my $r = typed_run( { '10.0.20.5' => { leader => 1 } }, [ 'holderunsealshare1', 'holderunsealshare2' ] );
	ok( ( grep {/node 0 \S+: still sealed, 1 more key opens it/} @{ $r->{said} } ), 'says one more key opens it' );
};

subtest 'perform still reports a node whose typed key was rejected as failed' => sub {
	my $r = typed_run( { '10.0.20.5' => {} }, ['typedunsealkey1'],
		one_node => { progress => 1, nonce => 'a-holders-round', on_key => sub { return ( '{"errors":["invalid key"]}', 0 ) } } );
	ok( ( grep {/node 0 \S+: failed to unseal/} @{ $r->{said} } ), 'says the node failed to unseal' );
	ok( !( grep {/more keys? opens? it/ && /still sealed/} @{ $r->{said} } ), 'does not call it a kept round' );
};

subtest 'perform falls back to the single-target path when BOSH discovery fails' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';

	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub { return ( undef, 1 ) };

	my $fallback_called = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::_unseal_single_target = sub {
		$fallback_called++;
		return $_[0]->done(1);
	};

	my $self   = build_self();
	my $result = $self->perform;

	is( $fallback_called, 1, 'falls back to the legacy single-target path' );
	is( $result, 1, 'propagates the fallback result' );
};

# --- prompting is off when post-deploy runs non-interactively ------------------------

subtest '_unseal_node never prompts when prompting is disabled' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	my $manual = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::_manual_unseal_node = sub { $manual++; 1 };
	install_run( sub { return ( JSON::PP::encode_json( { sealed => JSON::PP::true } ), 0 ) } );

	my $self = build_self();
	$self->{allow_prompts} = 0;
	my $result = $self->_unseal_node( { index => 0, ip => '10.0.20.5' }, [] );

	is( $manual, 0, 'skips the manual prompt' );
	is( $result->{unsealed}, 0, 'reports the node as still sealed' );
};

subtest '_unseal_single_target stops when the target is already unsealed' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	my $resolved = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::_resolve_seal_keys = sub { $resolved++; [] };
	my $calls = install_run( sub {
		my ($cmd) = @_;
		return ( '{"sealed": false}', 0 ) if $cmd =~ /vault status -format=json/;
		return ( '', 0 );
	} );

	my $self = build_self();
	is( $self->_unseal_single_target, 1, 'reports success' );
	is( $resolved, 0, 'never looks for keys' );
	ok( !( grep { $_->{cmd} =~ /safe -T \S+ unseal/ } @$calls ), 'never runs safe unseal again' );
};

subtest '_unseal_single_target reports failure instead of prompting when prompting is disabled' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::_resolve_seal_keys = sub { [] };
	my $calls = install_run( sub {
		my ($cmd) = @_;
		return ( '{"sealed": true}', 2 ) if $cmd =~ /vault status -format=json/;
		return ( '', 0 );
	} );

	my $self = build_self();
	$self->{allow_prompts} = 0;
	is( $self->_unseal_single_target, 0, 'reports failure' );
	ok( !( grep { $_->{opts}{interactive} } @$calls ), 'never runs anything interactively' );
};

# --- seal key resolution ----------------------------------------------------------

subtest '_resolve_seal_keys prefers keys handed over by the deploy' => sub {
	my $vault = MockVault->new( data => { key1 => 'BACKUPKEY' } );
	my $self  = build_self( seal_keys => [ 'HANDEDKEYONE', 'HANDEDKEYTWO' ], vault => $vault );
	my $calls = install_run( sub { return ( '', 0 ) } );

	is_deeply( $self->_resolve_seal_keys, [ 'HANDEDKEYONE', 'HANDEDKEYTWO' ], 'returns the handed keys' );
	is( scalar @$calls, 0, 'never asks the cluster' );
	ok( !$vault->{reads}, 'never reads the backup copy' );
};

subtest '_resolve_seal_keys falls back to the deploying vault backup' => sub {
	my $vault = MockVault->new(
		data => {
			key2       => 'BACKUPKEYTWO',
			key10      => 'BACKUPKEYTEN',
			key1       => 'BACKUPKEYONE',
			root_token => 'NOTANUNSEALKEY',
		}
	);
	my $self = build_self( vault => $vault );
	install_run( sub {
		my ($cmd) = @_;
		return ( '', 1 ) if $cmd =~ /safe -T \S+ auth status/;    # no leader, no auth
		return ( '', 0 );
	} );

	is_deeply(
		$self->_resolve_seal_keys($NODES),
		[ 'BACKUPKEYONE', 'BACKUPKEYTWO', 'BACKUPKEYTEN' ],
		'returns the backup keys in key-number order and skips non-key fields'
	);
	is_deeply( $vault->{reads}, ['/secret/lab/openbao/vault/seal/keys'], 'reads the backup under secrets_base' );
};

# A plain copy beside a handoff record means one of them belongs to an
# earlier cluster. A sealed node reports no cluster_id, and its threshold
# and share count can only rule a copy out, never in, so the kit cannot
# tell which copy is this cluster's and takes neither.
sub resolve_beside_handoff {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	my @said;
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { my $f = shift // ''; push @said, @_ ? sprintf( $f, @_ ) : $f };
	my $vault = MockVault->new( name => 'mgmt-vault', data => { key1 => 'BACKUPKEYONE', key2 => 'BACKUPKEYTWO' }, %o );
	my $self  = build_self( vault => $vault );
	install_run( sub { return ( '', 1 ) } );
	return { keys => $self->_resolve_seal_keys($NODES), said => \@said, vault => $vault };
}

subtest '_resolve_seal_keys takes no plain keys when a handoff record is also there' => sub {
	my $r = resolve_beside_handoff( handoff => 1 );
	is_deeply( $r->{keys}, [], 'returns no keys, so holders or the operator supply them' );
	ok( ( grep { m{/secret/lab/openbao/vault/seal/handoff} } @{ $r->{vault}{checks} } ), 'checks for the handoff record' );
	ok( ( grep { /earlier cluster/ } @{ $r->{said} } ), 'says one copy belongs to an earlier cluster' );
	ok( ( grep { index( $_, 'safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/keys secret/lab/openbao/vault/seal/keys-retired' ) >= 0 } @{ $r->{said} } ),
		'names the move that retires the plain copy' );
	ok( ( grep { index( $_, 'safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/handoff secret/lab/openbao/vault/seal/handoff-retired' ) >= 0 } @{ $r->{said} } ),
		'names the move that retires the handoff record' );
	ok( !( grep { /BACKUPKEY/ } @{ $r->{said} } ), 'never says a key' );
};

subtest '_resolve_seal_keys takes no plain keys when the handoff check does not finish' => sub {
	my $r = resolve_beside_handoff( deny_handoff => 1 );
	is_deeply( $r->{keys}, [], 'returns no keys, since a record may be there' );
	ok( ( grep { /could not check/i } @{ $r->{said} } ), 'says the check did not finish' );
};

subtest '_resolve_seal_keys takes the plain keys when no handoff record is there' => sub {
	my $r = resolve_beside_handoff();
	is_deeply( $r->{keys}, [ 'BACKUPKEYONE', 'BACKUPKEYTWO' ], 'returns the backup keys' );
};

# The same through the real Service::Vault of the library under test,
# against a fake safe, with and without read_flattened_secret.
package UnsealOldVault {
	require Service::Vault;
	our @ISA = ('Service::Vault');
	sub can { my ( $self, $m ) = @_; return undef if $m eq 'read_flattened_secret'; return $self->SUPER::can($m) }
}
package main;

for my $class (qw/Service::Vault UnsealOldVault/) {
	my $share = sub { unpack( 'H*', Digest::SHA::sha256( $_[0] ) ) . '01' };
	my $plain = { data => { key1 => $share->('ONE'), key2 => $share->('TWO') } };
	my $resolve = sub {
		my (%paths) = @_;
		no warnings 'redefine', 'once';
		local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { };
		FakeSafe::start( 'secret/lab/openbao/vault/seal/keys' => $plain, %paths );
		my $self = build_self( vault => bless( { url => 'https://10.99.0.10:8200', name => 'mgmt-vault' }, $class ) );
		install_run( sub { return ( '', 1 ) } );
		my $keys = $self->_resolve_seal_keys($NODES);
		FakeSafe::stop();
		return $keys;
	};
	subtest "_resolve_seal_keys reads the plain copy beside a handoff record as neither's ($class)" => sub {
		is_deeply( $resolve->( 'secret/lab/openbao/vault/seal/handoff' => { data => { share1 => 'CIPHERTEXT' } } ), [],
			'takes no plain keys beside a handoff record' );
		is_deeply( $resolve->( 'secret/lab/openbao/vault/seal/handoff' => 'denied' ), [], 'nor when the check is denied' );
		is_deeply( $resolve->( 'secret/lab/openbao/vault/seal/handoff' => 'failed' ), [], 'nor when the check does not finish' );
		is( scalar @{ $resolve->() }, 2, 'takes the plain keys when no handoff record is there' );
	};
}

# A deploy that ends with every node sealed says why the kit used no key,
# so the addon records where its keys came from, or why it took none.
sub key_outcome {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Genesis::Hook::Addon::Openbao::Unseal::info = sub { };
	my $self = build_self( %o, vault => exists $o{vault} ? $o{vault} : MockVault->new( name => 'mgmt-vault' ) );
	$self->{vault_obj} = undef if exists( $o{vault} ) && !defined( $o{vault} );
	install_run( $o{run} // sub { return ( '', 1 ) } );
	my $keys = $self->_resolve_seal_keys( $o{nodes} // $NODES );
	return ( $self->{key_outcome}, $keys );
}

subtest '_resolve_seal_keys records where its keys came from, or why it took none' => sub {
	my $path    = '/secret/lab/openbao/vault/seal/keys';
	my $handoff = '/secret/lab/openbao/vault/seal/handoff';
	my $plain   = { key1 => 'BACKUPKEYONE', key2 => 'BACKUPKEYTWO' };

	is_deeply( [ key_outcome( seal_keys => [ 'HANDEDKEYONE', 'HANDEDKEYTWO' ] ) ]->[0],
		{ source => 'handed', count => 2 }, 'keys handed over by the deploy' );
	is_deeply( [ key_outcome( vault => MockVault->new( data => $plain ) ) ]->[0],
		{ source => 'backup', count => 2, path => $path }, 'keys from the backup copy' );

	my ($both) = key_outcome( vault => MockVault->new( name => 'mgmt-vault', data => $plain, handoff => 1 ) );
	is_deeply( $both, {
		none    => 'both_copies',
		path    => $path,
		handoff => $handoff,
		retire  => [
			'safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/keys secret/lab/openbao/vault/seal/keys-retired',
			'safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/handoff secret/lab/openbao/vault/seal/handoff-retired',
		],
	}, 'none, beside a handoff record, with both retire commands' );
	is_deeply( [ key_outcome( vault => MockVault->new( data => $plain, deny_handoff => 1 ) ) ]->[0],
		{ none => 'handoff_unchecked', path => $path, handoff => $handoff, failed => 'denied' },
		'none, when the handoff check is denied' );

	is_deeply( [ key_outcome( vault => MockVault->new( url => 'https://10.0.20.5:443', data => $plain ) ) ]->[0],
		{ none => 'deploying_vault_is_cluster' }, 'none, from a deploying vault that is this cluster' );
	is_deeply( [ key_outcome( vault => MockVault->new( url => 'https://vault.nowhere.invalid', data => $plain ) ) ]->[0],
		{ none => 'cluster_unknown' }, 'none, when it cannot tell where the deploying vault is' );

	is_deeply( [ key_outcome( vault => MockVault->new( fail => 1 ) ) ]->[0],
		{ none => 'unreadable', path => $path, failed => 'failed' }, 'none, when the read does not finish' );
	is_deeply( [ key_outcome( vault => MockVault->new( data => {} ) ) ]->[0],
		{ none => 'absent', path => $path }, 'none, when nothing is stored' );
	is_deeply( [ key_outcome( vault => MockVault->new( data => { root_token => 'NOTANUNSEALKEY' } ) ) ]->[0],
		{ none => 'unusable', path => $path }, 'none, when the copy holds no key' );
	is_deeply( [ key_outcome( vault => undef ) ]->[0],
		{ none => 'no_vault' }, 'none, without a deploying vault' );
};

subtest '_resolve_seal_keys returns nothing when every source is empty' => sub {
	my $self = build_self( vault => MockVault->new( fail => 1 ) );
	install_run( sub { return ( '', 1 ) } );

	is_deeply( $self->_resolve_seal_keys, [], 'returns an empty list without dying' );
};

# --- waiting for an active node -----------------------------------------------------

subtest '_wait_for_active_node returns once a node reports itself active' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local $ENV{OPENBAO_ACTIVE_WAIT} = 30;
	my @pauses;
	local *Genesis::Hook::Addon::Openbao::Unseal::_pause = sub { push @pauses, $_[1] };

	my $polls = 0;
	install_run( sub {
		my ($cmd) = @_;
		return ( '', 1 ) unless $cmd =~ m{https://([\d.]+)/v1/sys/health};
		my $ip = $1;
		$polls++;
		my $active = $ip eq '10.0.24.5' && @pauses >= 2;
		return ( JSON::PP::encode_json( { sealed => JSON::PP::false, standby => $active ? JSON::PP::false : JSON::PP::true } ), 0 );
	} );

	my $self  = build_self();
	my $nodes = [ { index => 0, ip => '10.0.20.5' }, { index => 1, ip => '10.0.24.5' } ];
	is( $self->_wait_for_active_node($nodes), 1, 'reports an active node' );
	is( scalar @pauses, 2, 'kept polling until the election finished' );
};

subtest '_wait_for_active_node gives up after the limit' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local $ENV{OPENBAO_ACTIVE_WAIT} = 6;
	my @pauses;
	local *Genesis::Hook::Addon::Openbao::Unseal::_pause = sub { push @pauses, $_[1] };
	install_run( sub { return ( JSON::PP::encode_json( { sealed => JSON::PP::false, standby => JSON::PP::true } ), 0 ) } );

	my $self = build_self();
	is( $self->_wait_for_active_node( [ { index => 0, ip => '10.0.20.5' } ] ), 0, 'reports no active node' );
	is_deeply( \@pauses, [ 3, 3 ], 'stopped after the configured limit' );
};

# --- perform(): the post-deploy case with every node sealed --------------------------

subtest 'perform unseals a fully sealed cluster with handed keys and no cluster reads' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local $ENV{OPENBAO_ACTIVE_WAIT} = 3;
	local *Genesis::Hook::Addon::Openbao::Unseal::_pause = sub { };
	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub {
		return ( { Tables => [ { Rows => [ { ips => '10.0.20.5' }, { ips => '10.0.24.5' }, { ips => '10.0.28.5' } ] } ] }, 0 );
	};

	my %sealed = ( '10.0.20.5' => 1, '10.0.24.5' => 1, '10.0.28.5' => 1 );
	my $calls  = install_run( sub {
		my ($cmd) = @_;
		if ( $cmd =~ m{https://([\d.]+)/v1/sys/seal-status} ) {
			return ( JSON::PP::encode_json( { sealed => $sealed{$1} ? JSON::PP::true : JSON::PP::false } ), 0 );
		}
		if ( $cmd =~ m{https://([\d.]+)/v1/sys/unseal} ) {
			$sealed{$1} = 0;
			return ( JSON::PP::encode_json( { sealed => JSON::PP::false } ), 0 );
		}
		if ( $cmd =~ m{https://([\d.]+)/v1/sys/health} ) {
			return ( JSON::PP::encode_json( { sealed => JSON::PP::false, standby => $1 eq '10.0.20.5' ? JSON::PP::false : JSON::PP::true } ), 0 );
		}
		return ( '', 1 );    # any safe call would fail: no leader yet
	} );

	my $self   = build_self( seal_keys => [ 'HANDEDKEYONE', 'HANDEDKEYTWO', 'HANDEDKEYTHREE' ] );
	my $result = $self->perform;

	is( $result, 1, 'every node ends up unsealed' );
	is_deeply( [ sort values %sealed ], [ 0, 0, 0 ], 'all three nodes opened' );
	ok( !( grep { $_->{cmd} =~ /^safe / } @$calls ), 'never reads keys back through the cluster' );
	ok( ( grep { $_->{cmd} =~ m{sys/health} } @$calls ), 'waited for an active node' );
};

# --- finishing a holder-mode init --------------------------------------------------

sub drive_mount {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';
	local $ENV{OPENBAO_ACTIVE_WAIT} = 0;
	local *Genesis::Hook::Addon::Openbao::Unseal::read_json_from = sub {
		return $o{no_bosh} ? ( undef, 1 ) : ( { Tables => [ { Rows => [ { ips => '10.0.20.5' } ] } ] }, 0 );
	};
	my $target_url = $o{target_url} // 'https://10.0.20.5';
	local *Service::Vault::find_by_target = sub { return ( MockTarget->new($target_url) ) };
	my %ids = ( '10.0.20.5' => 'cluster-a', '10.0.99.9' => 'cluster-b' );
	my $sealed = 1;
	my $calls  = install_run( sub {
		my ($cmd) = @_;
		return ( JSON::PP::encode_json( { sealed => $sealed ? JSON::PP::true : JSON::PP::false } ), 0 ) if $cmd =~ m{sys/seal-status};
		if ( $cmd =~ m{sys/unseal} ) { $sealed = 0; return ( JSON::PP::encode_json( { sealed => JSON::PP::false } ), 0 ) }
		if ( $cmd =~ m{https://([\d.]+)(?::\d+)?/v1/sys/health} ) {
			return ( '', 7 ) unless $ids{$1};
			return ( JSON::PP::encode_json( { sealed => JSON::PP::false, standby => JSON::PP::false, cluster_id => $ids{$1} } ), 0 );
		}
		return ( JSON::PP::encode_json( { sealed => JSON::PP::true } ), 2 ) if $cmd =~ /^safe -T \S+ vault status -format=json$/;
		if ( $cmd =~ /^safe -T \S+ unseal$/ ) { $sealed = 0; return ( '', 0 ) }
		return ( $o{mounts} // '{"sys/":{},"identity/":{}}', $o{list_rc} // 0 ) if $cmd =~ /^safe -T \S+ vault secrets list -format=json$/;
		return ( '', 0 ) if $cmd =~ /^safe -T \S+ vault secrets enable /;
		return ( '', 0 ) if $cmd =~ /^safe -T \S+ set secret\/handshake /;
		return ( '', 0 ) if $cmd =~ /^safe -T \S+ status$/;
		return ( '', 1 );
	} );
	my $vault  = MockVault->new( handoff => $o{handoff}, mounted => $o{mounted} );
	my $self   = build_self( seal_keys => $o{manual} ? [] : ['HANDEDKEYONE'], vault => $vault );
	$self->{allow_prompts} = $o{manual} ? 1 : 0;
	my $result = $o{no_bosh} ? $self->_unseal_single_target : $self->perform;
	return { result => $result, calls => $calls, vault => $vault };
}

sub mount_calls { grep { $_->{cmd} =~ /vault secrets|set secret\/handshake/ } @{ $_[0]{calls} } }

subtest 'unseal creates the secret mount a holder-mode init left for it' => sub {
	my $r = drive_mount( handoff => 1 );
	is( $r->{result}, 1, 'reports success' );
	my @enable = grep { $_->{cmd} =~ /vault secrets enable/ } @{ $r->{calls} };
	is( scalar @enable, 1, 'enables one mount' );
	is_deeply( $enable[0]{args}, [ 'safe', '-T', 'lab-openbao', 'vault', 'secrets', 'enable', '-path=secret', 'kv-v2' ], 'a KV v2 mount at secret/' );
	ok( ( grep { $_->{cmd} eq 'safe -T lab-openbao set secret/handshake knock=knock' } @{ $r->{calls} } ), 'writes the handshake safe init would have written' );
	is_deeply( [ map { $_->[0] } @{ $r->{vault}{writes} // [] } ], ['/secret/lab/openbao/vault/seal/secret-mount'],
		'records that the mount is done at its own path, and never rewrites the handoff record' );
	is( $r->{vault}{writes}[0][1]{cluster_id}, 'cluster-a', 'ties the record to this cluster' );
};

subtest 'unseal makes the mount again for a cluster recreated since the record' => sub {
	for my $record ( { mounted_by => 'openbao unseal', cluster_id => 'cluster-old' }, { mounted_by => 'openbao unseal' } ) {
		my $label = defined( $record->{cluster_id} ) ? 'another cluster_id' : 'no cluster_id';
		my $r = drive_mount( handoff => 1, mounted => $record );
		ok( ( grep { $_->{cmd} =~ /vault secrets enable -path=secret kv-v2/ } @{ $r->{calls} } ), "creates the mount past a record with $label" );
		is( $r->{vault}{writes}[0][1]{cluster_id}, 'cluster-a', 'records it again for this cluster' );
	}
};

subtest 'unseal leaves an existing secret mount alone and records it' => sub {
	my $r = drive_mount( handoff => 1, mounts => '{"secret/":{"type":"kv"},"sys/":{}}' );
	ok( !( grep { $_->{cmd} =~ /vault secrets enable|set secret\/handshake/ } @{ $r->{calls} } ), 'creates nothing' );
	is( scalar @{ $r->{vault}{writes} // [] }, 1, 'records the mount as done' );
};

subtest 'unseal checks no mount once the record says it is done' => sub {
	my $r = drive_mount( handoff => 1, mounted => 1 );
	is( scalar( mount_calls($r) ), 0, 'lists and creates nothing' );
};

subtest 'unseal touches no mount without a handoff record' => sub {
	my $r = drive_mount( handoff => 0 );
	ok( !( grep { $_->{cmd} =~ /^safe / } @{ $r->{calls} } ), 'makes no safe call at all' );
};

subtest 'unseal creates no mount when it cannot list the mounts' => sub {
	my $r = drive_mount( handoff => 1, list_rc => 2 );
	ok( !( grep { $_->{cmd} =~ /vault secrets enable/ } @{ $r->{calls} } ), 'creates nothing' );
	ok( !$r->{vault}{writes}, 'records nothing' );
	is( $r->{result}, 1, 'still reports the unseal a success' );
};

subtest 'unseal creates no mount through a safe target that reaches another cluster' => sub {
	for my $url ( 'https://10.0.99.9', 'https://10.0.77.7' ) {
		my $r = drive_mount( handoff => 1, target_url => $url );
		is( scalar( mount_calls($r) ), 0, "lists and creates nothing through $url" );
		ok( !$r->{vault}{writes}, 'records nothing' );
		is( $r->{result}, 1, 'still reports the unseal a success' );
	}
};

subtest 'the single-target unseal creates the secret mount after keys entered by hand' => sub {
	my $r = drive_mount( handoff => 1, no_bosh => 1, manual => 1 );
	ok( ( grep { $_->{cmd} =~ /^safe -T lab-openbao unseal$/ && $_->{opts}{interactive} } @{ $r->{calls} } ), 'asks for the keys' );
	ok( ( grep { $_->{cmd} =~ /vault secrets enable -path=secret kv-v2/ } @{ $r->{calls} } ), 'creates the mount' );
	is( $r->{vault}{writes}[0][1]{cluster_id}, 'cluster-a', 'records it for this cluster' );
};

subtest 'the single-target unseal also creates the secret mount' => sub {
	my $r = drive_mount( handoff => 1, no_bosh => 1 );
	is( $r->{result}, 1, 'reports success' );
	ok( ( grep { $_->{cmd} =~ /vault secrets enable -path=secret kv-v2/ } @{ $r->{calls} } ), 'creates the mount' );
};

# --- never the in-cluster copy ---------------------------------------------------------

subtest '_resolve_seal_keys never asks the cluster for its own copy' => sub {
	my $vault = MockVault->new( data => { key1 => 'BACKUPKEYONE' } );
	my $self  = build_self( vault => $vault );
	my $calls = install_run( sub { return ( 'INCLUSTERKEY', 0 ) } );

	is_deeply( $self->_resolve_seal_keys($NODES), ['BACKUPKEYONE'], 'returns the backup keys' );
	ok( !( grep { $_->{cmd} =~ m{secret/vault/seal} || $_->{cmd} =~ /^safe / } @$calls ), 'makes no safe call and names no in-cluster seal path' );
	ok( !Genesis::Hook::Addon::Openbao::Unseal->can('_load_stored_seal_keys'), 'the in-cluster reader is gone' );
};

subtest '_resolve_seal_keys skips a deploying vault that is this cluster' => sub {
	my $vault = MockVault->new( url => 'https://10.0.20.5:443', data => { key1 => 'INCLUSTERKEY' } );
	my $self  = build_self( vault => $vault );
	install_run( sub { return ( '', 1 ) } );

	is_deeply( $self->_resolve_seal_keys( [ { index => 0, ip => '10.0.20.5' } ] ), [], 'returns nothing' );
	ok( !$vault->{reads}, 'never reads it' );
};

subtest '_resolve_seal_keys reads nothing when it cannot tell where the deploying vault is' => sub {
	my $vault = MockVault->new( url => 'https://vault.nowhere.invalid', data => { key1 => 'MAYBEINCLUSTER' } );
	my $self  = build_self( vault => $vault );
	install_run( sub { return ( '', 1 ) } );

	is_deeply( $self->_resolve_seal_keys($NODES), [], 'returns nothing for a name that does not resolve' );
	is_deeply( $self->_resolve_seal_keys(), [], 'returns nothing when no node address is known' );
	ok( !$vault->{reads}, 'never reads it' );
};

subtest '_resolve_seal_keys skips a deploying vault with this cluster\'s cluster_id' => sub {
	my $vault = MockVault->new( url => 'https://10.9.9.9', data => { key1 => 'INCLUSTERKEY' } );
	my $self  = build_self( vault => $vault );
	install_run( sub {
		my ($cmd) = @_;
		return ( '{"cluster_id":"cluster-a","sealed":false}', 0 ) if $cmd =~ m{ https://(10\.9\.9\.9|10\.0\.20\.5)/v1/sys/health$};
		return ( '', 1 );
	} );

	is_deeply( $self->_resolve_seal_keys($NODES), [], 'returns nothing' );
	ok( !$vault->{reads}, 'never reads a load balancer in front of this cluster' );
};

subtest '_unseal_single_target takes the env-name target as the cluster address' => sub {
	no strict 'refs';
	no warnings 'redefine', 'once';
	local *Service::Vault::find_by_target = sub { return ( MockTarget->new('https://10.0.20.5') ) };

	my @stdin;
	install_run( sub {
		my ( $cmd, $opts ) = @_;
		return ( '{"sealed": true}', 2 ) if $cmd =~ /vault status -format=json/;
		push @stdin, $opts->{stdin} if $cmd =~ /^safe -T \S+ unseal$/ && defined $opts->{stdin};
		return ( '', 0 );
	} );

	my $vault = MockVault->new( data => { key1 => 'BACKUPKEYONE' } );
	is( build_self( vault => $vault )->_unseal_single_target, 1, 'unseals with the backup' );
	is_deeply( $vault->{reads}, ['/secret/lab/openbao/vault/seal/keys'], 'reads the backup in a vault at another address' );
	is_deeply( \@stdin, ["BACKUPKEYONE\n"], 'hands the keys to safe on stdin' );

	$vault = MockVault->new( url => 'https://10.0.20.5:443', data => { key1 => 'INCLUSTERKEY' } );
	my $self = build_self( vault => $vault );
	$self->{allow_prompts} = 0;
	$self->_unseal_single_target;
	ok( !$vault->{reads}, 'reads nothing when the deploying vault is the env-name target' );
};

done_testing;
