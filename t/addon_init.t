#!/usr/bin/env perl
# Coverage for hooks/addon-init~i.pm.
#
# Init never keeps a share inside the OpenBAO the share unseals. Before it
# initializes anything, it proves that the deploying vault answers and takes
# a write and that no node of the new cluster is initialized yet. It then
# runs `safe init --no-persist --json`, writes key1..keyN to
# <secrets_base>vault/seal/keys in the deploying vault through safe's stdin,
# reads them back, and compares digests. When that write fails it prints
# the shares once and fails, because the printout is the last copy.
#
# These tests drive perform() itself with a recording `run` stub, a fake
# deploying vault, and BOSH discovery stubbed out. Every share and the root
# token are throwaway strings, and a guard checks that none of them ever
# reaches an argv element or a log message.
#
# Requires the real genesis Perl library on GENESIS_LIB or ~/.genesis/lib,
# same as hooks/addon-init~i.pm itself expects.

use v5.20;
use warnings;
use FindBin;
use Test::More;
use JSON::PP;

require "$FindBin::Bin/../hooks/addon-init~i.pm";

my @SHARES = map {"FAKESHARE${_}AAAA"} 1 .. 5;
my $ROOT   = 'FAKEROOTTOKENBBBB';

# --- mocks -------------------------------------------------------------------

package MockBosh {
	sub new     { bless {}, shift }
	sub execute { return '' }
}

package MockEnv {
	sub new { my ( $c, %a ) = @_; bless { params => {}, %a }, $c }
	sub name         { 'lab-openbao' }
	sub secrets_base { 'secret/lab/openbao/' }
	sub bosh         { MockBosh->new }
	sub lookup {
		my ( $self, $key, $default ) = @_;
		my ($name) = $key =~ /^params\.(.+)$/;
		return exists $self->{params}{$name} ? $self->{params}{$name} : $default;
	}
}

# The deploying vault. It keeps what it is given in memory, records every
# call, and can be told to fail at each step.
package MockProvider {
	sub new { my ( $c, %a ) = @_; bless { store => {}, calls => [], %a }, $c }
	sub url { 'https://10.0.0.5:8200' }
	sub status {
		my ($self) = @_;
		die "connection refused\n" if $self->{status_dies};
		return $self->{status} // 'ok';
	}
	sub has {
		my ( $self, $path ) = @_;
		push @{ $self->{calls} }, { op => 'has', args => [$path] };
		return exists $self->{store}{$path} ? 1 : 0;
	}
	sub set_path {
		my ( $self, $path, $data ) = @_;
		push @{ $self->{calls} }, { op => 'set_path', args => [ $path, %$data ] };
		die "permission denied\n" if $self->{set_path_error};
		$self->{store}{$path}{$_} = $data->{$_} for keys %$data;
		return $data;
	}
	sub query {
		my ( $self, $opts, @args ) = @_;
		push @{ $self->{calls} }, { op => 'query', opts => $opts, args => [@args] };
		return ( '', 2, 'permission denied' ) if $self->{query_error};
		if ( $args[0] eq 'set' && $args[2] =~ /^(\w+)\@-$/ ) {
			$self->{store}{ $args[1] }{$1} = $opts->{stdin};
			return ( '', 0, '' );
		}
		return ( '', 1, 'unexpected query' );
	}
	sub get {
		my ( $self, $path ) = @_;
		push @{ $self->{calls} }, { op => 'get', args => [$path] };
		my %copy = %{ $self->{store}{$path} || {} };
		$copy{key2} = 'SOMETHINGELSE' if $self->{corrupt_readback} && exists $copy{key2};
		return \%copy;
	}
}

package main;

# drive - run perform() once and return what it did
#   init_out   what `safe init` prints, default a well-formed JSON result
#   init_rc    its exit code
#   nodes      { ip => sys/init answer }, default one uninitialized node
#   provider   the deploying vault, default a working MockProvider
#   vault_dies make $self->vault die, as when no deploying vault is set
sub drive {
	my (%o) = @_;
	no strict 'refs';
	no warnings 'redefine', 'once';

	my $init_out = exists $o{init_out}
		? $o{init_out}
		: JSON::PP->new->pretty->encode( { seal_keys => \@SHARES, root_token => $ROOT } );
	my $nodes    = $o{nodes} // { '10.0.1.7' => '{"initialized":false}' };
	my $provider = $o{provider} // MockProvider->new;

	my ( @calls, @messages, $printed );
	local *Genesis::Hook::Addon::Openbao::Init::read_json_from = sub {
		return ( { Tables => [ { Rows => [ map { { ips => $_ } } sort keys %$nodes ] } ] }, 0 );
	};
	local *Genesis::Hook::Addon::Openbao::Init::info = sub {
		my $fmt = shift // '';
		push @messages, @_ ? sprintf( $fmt, @_ ) : $fmt;
	};
	local *Genesis::Hook::Addon::Openbao::Init::run = sub {
		my $opts = ( ref( $_[0] ) eq 'HASH' ) ? shift : {};
		my @args = @_;
		my $cmd  = join( ' ', @args );
		push @calls, { opts => $opts, args => [@args], cmd => $cmd };
		if ( $cmd =~ m{^curl .*https://([\d.]+)/v1/sys/init$} && $cmd !~ /-X PUT/ ) {
			my $answer = $nodes->{$1};
			return defined($answer) ? ( $answer, 0, '' ) : ( '', 7, '' );
		}
		return ( '', 0, '' ) if $cmd =~ /^safe target /;
		return ( $init_out, $o{init_rc} // 0, '' ) if $cmd =~ /^safe -T \S+ init\b/;
		return ( '', 0, '' );
	};

	my $env  = MockEnv->new( params => $o{params} // {} );
	my $self = bless { env => $env }, 'Genesis::Hook::Addon::Openbao::Init';
	local *Genesis::Hook::Addon::Openbao::Init::vault = sub {
		die "no deploying vault is configured\n" if $o{vault_dies};
		return $provider;
	};

	my $result;
	{
		open( my $out, '>', \$printed ) or die;
		my $old = select($out);
		$result = $self->perform;
		select($old);
	}

	return {
		result   => $result,
		calls    => \@calls,
		messages => \@messages,
		printed  => $printed // '',
		provider => $provider,
		self     => $self,
	};
}

sub init_calls { grep { $_->{cmd} =~ /^safe -T \S+ init\b/ || $_->{cmd} =~ m{-X PUT .*sys/init} } @{ $_[0]{calls} } }

# Every argv element of every command and every vault call, as text.
sub all_argv {
	my ($r) = @_;
	return (
		( map { @{ $_->{args} } } @{ $r->{calls} } ),
		( map { @{ $_->{args} } } @{ $r->{provider}{calls} } ),
	);
}

sub no_secret_in {
	my ( $label, @texts ) = @_;
	my @hits;
	for my $text (@texts) {
		next unless defined $text;
		for my $secret ( @SHARES, $ROOT ) {
			push @hits, $secret if index( $text, $secret ) >= 0;
		}
	}
	ok( !@hits, $label ) or diag( scalar(@hits) . ' secret value(s) found' );
}

# --- default mode: the happy path ---------------------------------------------

subtest 'default mode runs safe init with --no-persist and --json' => sub {
	my $r = drive();
	my @init = init_calls($r);
	is( scalar @init, 1, 'one init call' );
	is_deeply( $init[0]{args}, [ 'safe', '-T', 'lab-openbao', 'init', '--no-persist', '--json' ], 'asks safe not to persist and to answer in JSON' );
	ok( $init[0]{opts}{redact_output}, 'keeps the init output out of the trace' );
	is( $r->{result}, 1, 'reports success' );
};

subtest 'default mode writes no seal path on the cluster' => sub {
	my $r = drive();
	my @cluster_writes = grep { $_->{cmd} =~ m{^safe -T \S+ (set|write|cp|mv)\b} } @{ $r->{calls} };
	is( scalar @cluster_writes, 0, 'no safe write against the cluster target' );
	ok( !( grep { $_->{cmd} =~ m{vault/seal} } @{ $r->{calls} } ), 'no command names a vault/seal path' );
};

subtest 'default mode writes the shares to the deploying vault and reads them back' => sub {
	my $r = drive();
	my $p = $r->{provider};
	is_deeply(
		$p->{store}{'secret/lab/openbao/vault/seal/keys'},
		{ map { ( "key$_" => $SHARES[ $_ - 1 ] ) } 1 .. 5 },
		'key1..key5 sit under secrets_base at vault/seal/keys'
	);
	my @writes = grep { $_->{op} eq 'query' } @{ $p->{calls} };
	is( scalar @writes, 5, 'one write per share' );
	is_deeply( [ map { $_->{args}[2] } @writes ], [ map {"key$_\@-"} 1 .. 5 ], 'each share goes to safe on stdin' );
	ok( ( grep { $_->{op} eq 'get' && $_->{args}[0] eq 'secret/lab/openbao/vault/seal/keys' } @{ $p->{calls} } ), 'reads the shares back' );
	is_deeply( $r->{self}{seal_keys}, \@SHARES, 'keeps the shares in memory for post-deploy' );
};

subtest 'default mode prints no share and no root token on success' => sub {
	my $r = drive();
	no_secret_in( 'nothing printed or logged holds a secret', $r->{printed}, @{ $r->{messages} } );
	no_secret_in( 'no argv element holds a secret', all_argv($r) );
};

# --- the preflight ----------------------------------------------------------------

subtest 'init refuses before any init call when no deploying vault answers' => sub {
	my $r = drive( vault_dies => 1 );
	is( scalar( init_calls($r) ), 0, 'never calls init' );
	is( $r->{result}, 0, 'fails' );
	ok( ( grep {/deploying vault/} @{ $r->{messages} } ), 'says the deploying vault is the problem' );
};

subtest 'init refuses when the deploying vault is sealed, unreachable, or uninitialized' => sub {
	for my $status ( 'sealed', 'uninitialized', 'unreachable - connection refused' ) {
		my $r = drive( provider => MockProvider->new( status => $status ) );
		is( scalar( init_calls($r) ), 0, "never calls init when it is $status" );
		is( $r->{result}, 0, "fails when it is $status" );
	}
	my $r = drive( provider => MockProvider->new( status_dies => 1 ) );
	is( scalar( init_calls($r) ), 0, 'never calls init when the status check dies' );
};

subtest 'init refuses when the deploying vault rejects the probe write' => sub {
	my $r = drive( provider => MockProvider->new( set_path_error => 1 ) );
	is( scalar( init_calls($r) ), 0, 'never calls init' );
	is( $r->{result}, 0, 'fails' );
	ok( ( grep { $_->{op} eq 'set_path' && $_->{args}[0] =~ m{^secret/lab/openbao/vault/seal/} } @{ $r->{provider}{calls} } ),
		'probes under vault/seal/ in the deploying vault' );
};

subtest 'init refuses when a node already reports itself initialized' => sub {
	my $r = drive( nodes => { '10.0.1.7' => '{"initialized":true}' } );
	is( scalar( init_calls($r) ), 0, 'never calls init' );
	is( $r->{result}, 0, 'fails' );

	$r = drive( nodes => { '10.0.1.7' => '{"initialized":false}', '10.0.1.8' => '{"initialized":true}' } );
	is( scalar( init_calls($r) ), 0, 'never calls init when any peer is initialized' );
};

subtest 'init refuses when the deploying vault already holds shares at the path' => sub {
	my $p = MockProvider->new;
	$p->{store}{'secret/lab/openbao/vault/seal/keys'} = { key1 => 'OLDSHARE' };
	my $r = drive( provider => $p );
	is( scalar( init_calls($r) ), 0, 'never calls init' );
	is( $r->{result}, 0, 'fails' );
	is_deeply( $p->{store}{'secret/lab/openbao/vault/seal/keys'}, { key1 => 'OLDSHARE' }, 'leaves the old copy alone' );
};

subtest 'init refuses a malformed holder list before anything else' => sub {
	my $r = drive( params => { seal_threshold => 3 } );
	is( scalar( init_calls($r) ), 0, 'never calls init' );
	is( $r->{result}, 0, 'fails' );
	ok( !( grep { $_->{cmd} =~ /sys\/init/ } @{ $r->{calls} } ), 'never asks a node anything' );
};

# --- default mode: the write fails ---------------------------------------------------

subtest 'a failed share write prints the shares once and fails' => sub {
	my $r = drive( provider => MockProvider->new( query_error => 1 ) );
	is( $r->{result}, 0, 'fails' );
	like( $r->{printed}, qr/\Q$_\E/, 'prints a share' ) for @SHARES;
	unlike( $r->{printed}, qr/\Q$ROOT\E/, 'never prints the root token' );
	no_secret_in( 'no log message holds a secret', @{ $r->{messages} } );
	ok( !$r->{self}{seal_keys}, 'hands no shares to post-deploy' );
};

subtest 'a failed digest check prints the shares once and fails' => sub {
	my $r = drive( provider => MockProvider->new( corrupt_readback => 1 ) );
	is( $r->{result}, 0, 'fails' );
	like( $r->{printed}, qr/\Q$SHARES[0]\E/, 'prints the shares' );
	unlike( $r->{printed}, qr/\Q$ROOT\E/, 'never prints the root token' );
};

# --- default mode: bad init output -------------------------------------------------------

subtest 'unparsable init output, including the old "safe has written" text, leaks nothing' => sub {
	my $text = join( "\n", map( {"Unseal Key #$_: $SHARES[$_-1]"} 1 .. 5 ), "Initial Root Token: $ROOT",
		'safe has written the unseal keys at secret/vault/seal/keys' );
	for my $case ( [ 'text output', $text, 0 ], [ 'truncated JSON', substr( qq({"seal_keys":["$SHARES[0]","$SHARES[1]"],"root_token":"$ROOT"), 0, -3 ), 1 ], [ 'nothing', '', 2 ] ) {
		my ( $label, $out, $rc ) = @$case;
		my $r = drive( init_out => $out, init_rc => $rc );
		is( $r->{result}, 0, "fails on $label" );
		no_secret_in( "nothing printed or logged holds a secret on $label", $r->{printed}, @{ $r->{messages} } );
		is_deeply( $r->{provider}{store}{'secret/lab/openbao/vault/seal/keys'}, undef, "stores nothing on $label" );
	}
};

subtest 'a malformed share in the JSON is refused without being echoed' => sub {
	my $bad = JSON::PP->new->encode( { seal_keys => [ $SHARES[0], "$SHARES[1] not-a-share!" ], root_token => $ROOT } );
	my $r = drive( init_out => $bad );
	is( $r->{result}, 0, 'fails' );
	no_secret_in( 'nothing printed or logged holds a secret', $r->{printed}, @{ $r->{messages} } );
};

subtest 'shares are stored even when safe init exits non-zero after initializing' => sub {
	my $r = drive( init_rc => 1 );
	is_deeply(
		[ map { $r->{provider}{store}{'secret/lab/openbao/vault/seal/keys'}{"key$_"} } 1 .. 5 ],
		\@SHARES, 'the shares safe returned reach the deploying vault'
	);
	is( $r->{result}, 0, 'still reports failure, because the cluster may not be unsealed or mounted' );
	no_secret_in( 'nothing printed or logged holds a secret', $r->{printed}, @{ $r->{messages} } );
};

done_testing;
