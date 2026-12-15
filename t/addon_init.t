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
use File::Basename ();
use lib "$FindBin::Bin/lib";
use FakeSafe;

require "$FindBin::Bin/../hooks/addon-init~i.pm";

my @SHARES = map {"FAKESHARE${_}AAAA"} 1 .. 5;
my $ROOT   = 'FAKEROOTTOKENBBBB';
my @CIPHERS = map {"FAKECIPHER${_}CCCC"} 1 .. 3;

# No test asks real DNS: no name resolves.
{
	no warnings 'redefine', 'once';
	*Genesis::Hook::_seal_custody::Openbao::_lookup_name = sub { return () };
}

# --- mocks -------------------------------------------------------------------

package MockBosh {
	sub new     { bless {}, shift }
	sub execute { return '' }
}

package MockEnv {
	sub new { my ( $c, %a ) = @_; bless { params => {}, %a }, $c }
	sub name         { 'lab-openbao' }
	sub secrets_base { $_[0]{secrets_base} // 'secret/lab/openbao/' }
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
	sub url { $_[0]{url} // 'https://10.0.0.5:8200' }
	sub name { $_[0]{name} }
	sub status {
		my ($self) = @_;
		die "connection refused\n" if $self->{status_dies};
		return $self->{status} // 'ok';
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
		# safe exists: 0 for a secret that is there, 1 and nothing said for
		# one that is not.
		return exists $self->{store}{ $args[-1] } ? ( '', 0, '' ) : ( '', 1, '' ) if $args[0] eq 'exists';
		return ( '', 2, 'permission denied' ) if $self->{query_error};
		if ( $args[0] eq 'set' && $args[2] =~ /^(\w+)\@-$/ ) {
			$self->{store}{ $args[1] }{$1} = $opts->{stdin};
			return ( '', 0, '' );
		}
		if ( $args[0] eq 'delete' ) {
			return ( '', 1, 'permission denied' ) if $self->{delete_error};
			delete $self->{store}{ $args[-1] };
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
		return ( { Tables => [ { Rows => [ ( map { { instance => "openbao/$_", ips => $_ } } sort keys %$nodes ), @{ $o{extra_rows} // [] } ] } ] }, 0 );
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
			$answer = @$answer > 1 ? shift(@$answer) : $answer->[0] if ref($answer) eq 'ARRAY';
			return defined($answer) ? ( $answer, 0, '' ) : ( '', 7, '' );
		}
		if ( $cmd eq 'safe target --json' ) {
			return ( '', 0, '' ) unless defined $o{current_target};
			return ( JSON::PP::encode_json( { name => $o{current_target} } ), 0, '' );
		}
		return ( '', 0, '' ) if $cmd =~ /^safe target /;
		return ( $init_out, $o{init_rc} // 0, $o{init_err} // '' ) if $cmd =~ /^safe -T \S+ init\b/;
		if ( $cmd =~ m{-X PUT .*https://[\d.]+/v1/sys/init$} ) {
			if ( $cmd =~ /--data-binary \@(\S+)/ && -f $1 ) {
				my $file = $1;
				open( my $fh, '<', $file ) or die "cannot read $file: $!";
				$calls[-1]{body}     = do { local $/; <$fh> };
				$calls[-1]{body_at}  = $file;
				$calls[-1]{mode}     = ( stat $file )[2] & 07777;
				$calls[-1]{dir_mode} = ( stat( File::Basename::dirname($file) ) )[2] & 07777;
			}
			my $answer = exists $o{sys_init_out}
				? $o{sys_init_out}
				: JSON::PP->new->encode( { keys => [@CIPHERS], keys_base64 => [@CIPHERS], root_token => $ROOT } );
			return ( $answer, $o{sys_init_rc} // 0, '' );
		}
		return ( '', $o{auth_rc} // 0, '' ) if $cmd =~ /^safe -T \S+ auth token$/;
		return ( '', 0, '' );
	};

	my ( @prompts, @unsealed_with );
	my @answers = @{ $o{answers} // [] };
	local *Genesis::Hook::Addon::Openbao::Init::_prompt_share = sub { push @prompts, $_[1]; return shift @answers };
	local *Genesis::Hook::Addon::Openbao::Init::_unseal_with = sub { push @unsealed_with, $_[1]; return $o{unseal_rc} // 1 };

	my $env  = MockEnv->new( params => $o{params} // {}, ( exists $o{secrets_base} ? ( secrets_base => $o{secrets_base} ) : () ) );
	my $self = bless { env => $env, ( exists $o{allow_prompts} ? ( allow_prompts => $o{allow_prompts} ) : () ) }, 'Genesis::Hook::Addon::Openbao::Init';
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
		prompts  => \@prompts,
		unsealed => \@unsealed_with,
	};
}

sub init_calls { grep { $_->{cmd} =~ /^safe -T \S+ init\b/ || $_->{cmd} =~ m{-X PUT .*sys/init} } @{ $_[0]{calls} } }

# target_calls - the safe target commands a run made, in order
sub target_calls { map { $_->{cmd} } grep { $_->{cmd} =~ /^safe target / } @{ $_[0]{calls} } }

subtest 'init names the cluster in safe and puts back the current target' => sub {
	my $r = drive( current_target => 'ocfp-lab-mgmt', provider => MockProvider->new( name => 'mgmt-vault' ) );
	my @targets = target_calls($r);
	ok( ( grep { m{^safe target --no-strongbox https://10\.0\.1\.7 -k lab-openbao$} } @targets ), 'points the env alias at the node' );
	is( $targets[-1], 'safe target ocfp-lab-mgmt', 'and then makes the earlier target current again' );
};

subtest 'init makes the deploying vault current when the env alias was' => sub {
	my $r = drive( current_target => 'lab-openbao', provider => MockProvider->new( name => 'mgmt-vault' ) );
	is( ( target_calls($r) )[-1], 'safe target mgmt-vault', 'never leaves the sealed cluster current' );
};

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
	ok( $init[0]{opts}{redact_stderr}, 'keeps its stderr out of the trace on every Genesis build' );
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
	my @writes = grep { $_->{op} eq 'query' && $_->{args}[0] eq 'set' } @{ $p->{calls} };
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

subtest 'init removes its probe write once the write has worked' => sub {
	my $r = drive();
	is( $r->{result}, 1, 'succeeds' );
	ok( !exists $r->{provider}{store}{'secret/lab/openbao/vault/seal/init-preflight'}, 'leaves no probe behind' );
	ok( ( grep { $_->{op} eq 'query' && join( ' ', @{ $_->{args} } ) eq 'delete -f -a -D secret/lab/openbao/vault/seal/init-preflight' } @{ $r->{provider}{calls} } ),
		'destroys every version of the probe' );

	$r = drive( provider => MockProvider->new( delete_error => 1 ) );
	is( $r->{result}, 1, 'a probe it cannot remove does not stop init' );
	ok( ( grep {/init-preflight/} @{ $r->{messages} } ), 'names the probe it left behind' );
};

subtest 'init refuses when a node already reports itself initialized' => sub {
	my $r = drive( nodes => { '10.0.1.7' => '{"initialized":true}' } );
	is( scalar( init_calls($r) ), 0, 'never calls init' );
	is( $r->{result}, 0, 'fails' );

	$r = drive( nodes => { '10.0.1.7' => '{"initialized":false}', '10.0.1.8' => '{"initialized":true}' } );
	is( scalar( init_calls($r) ), 0, 'never calls init when any peer is initialized' );
};

subtest 'init refuses when any node does not answer' => sub {
	my $r = drive( nodes => { '10.0.1.7' => '{"initialized":false}', '10.0.1.8' => undef } );
	is( scalar( init_calls($r) ), 0, 'never calls init while a peer is silent' );
	is( $r->{result}, 0, 'fails' );
	ok( ( grep {/10\.0\.1\.8/} @{ $r->{messages} } ), 'names the silent node' );
	ok( !( grep { $_->{op} eq 'set_path' } @{ $r->{provider}{calls} } ), 'writes nothing to the deploying vault' );

	$r = drive( extra_rows => [ { instance => 'openbao/2', ips => '' } ] );
	is( scalar( init_calls($r) ), 0, 'never calls init while a BOSH row has no IP' );
	is( $r->{result}, 0, 'fails' );
	ok( ( grep {m{openbao/2}} @{ $r->{messages} } ), 'names the node with no IP' );
};

subtest 'init refuses when the deploying vault is this cluster' => sub {
	for my $url ( 'https://10.0.1.7', 'https://10.0.1.7:443/' ) {
		my $r = drive( provider => MockProvider->new( url => $url ) );
		is( scalar( init_calls($r) ), 0, "never calls init with the deploying vault at $url" );
		is( $r->{result}, 0, 'fails' );
		ok( !( grep { $_->{op} eq 'set_path' } @{ $r->{provider}{calls} } ), 'writes no probe into the cluster' );
		ok( ( grep {/is this OpenBAO/} @{ $r->{messages} } ), 'says why' );
	}
};

subtest 'init refuses when it cannot tell whether the deploying vault is this cluster' => sub {
	my $r = drive( provider => MockProvider->new( url => 'https://vault.nowhere.invalid' ) );
	is( scalar( init_calls($r) ), 0, 'never calls init' );
	is( $r->{result}, 0, 'fails, which is the safe side for init' );
	ok( ( grep {/cannot tell/} @{ $r->{messages} } ), 'says why' );
};

subtest 'init refuses when the deploying vault already holds shares at the path' => sub {
	my $p = MockProvider->new( name => 'mgmt-vault' );
	$p->{store}{'secret/lab/openbao/vault/seal/keys'} = { key1 => 'OLDSHARE' };
	my $r = drive( provider => $p );
	is( scalar( init_calls($r) ), 0, 'never calls init' );
	is( $r->{result}, 0, 'fails' );
	is_deeply( $p->{store}{'secret/lab/openbao/vault/seal/keys'}, { key1 => 'OLDSHARE' }, 'leaves the old copy alone' );
	ok( ( grep { index( $_, 'safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/keys secret/lab/openbao/vault/seal/keys-retired' ) >= 0 } @{ $r->{messages} } ),
		'names the command that moves the old copy aside, through the deploying vault target' );
};

subtest 'the move advice is a path safe accepts, whatever shape secrets_base has' => sub {
	for my $base ( '/secret/lab/openbao/', 'secret//lab/openbao/', '//secret/lab//openbao/' ) {
		my $p = MockProvider->new( name => 'mgmt-vault' );
		$p->{store}{ $base . 'vault/seal/keys' } = { key1 => 'OLDSHARE' };
		my $r = drive( provider => $p, secrets_base => $base );
		is( scalar( init_calls($r) ), 0, "never calls init for '$base'" );
		my ($line) = grep { /safe -T mgmt-vault move/ } @{ $r->{messages} };
		ok( defined $line, "gives the move command for '$base'" ) or next;
		my ( $src, $dst ) = $line =~ /move -d (\S+) ([^\s}]+)/ ? ( $1, $2 ) : ( '', '' );
		is( $src, 'secret/lab/openbao/vault/seal/keys', "source has no leading or double slash for '$base'" );
		is( $dst, 'secret/lab/openbao/vault/seal/keys-retired', "destination has no leading or double slash for '$base'" );
	}
};

# --- the existence check, through the real Service::Vault ----------------------

# Service::Vault's has() answers false for a check that failed in Genesis
# 3.2.0 and in some later builds, which would read as nothing stored and let
# init write over the only shares of a live cluster. These run the real
# Service::Vault of the library under test against a fake safe, as it is and
# with read_flattened_secret hidden from can(), which is how the kit tells
# the builds apart. Only status is answered here, because it dials the vault.
package InitRealVault {
	require Service::Vault;
	our @ISA = ('Service::Vault');
	sub status { 'ok' }
}
package InitOldVault {
	our @ISA = ('InitRealVault');
	sub can { my ( $self, $m ) = @_; return undef if $m eq 'read_flattened_secret'; return $self->SUPER::can($m) }
}
package main;

my $DEST    = 'secret/lab/openbao/vault/seal/keys';
my $HANDOFF = 'secret/lab/openbao/vault/seal/handoff';
for my $class (qw/InitRealVault InitOldVault/) {
	for my $case ( [ 'default', $HANDOFF, undef ], [ 'holder', $DEST, 1 ] ) {
		my ( $mode, $other, $holder ) = @$case;
		for my $answer (qw/denied failed/) {
			subtest "$mode mode refuses when the check of the other mode's copy is $answer ($class)" => sub {
				FakeSafe::start( $other => $answer );
				my $r = drive( ( $holder ? ( params => holder_params(), allow_prompts => 0 ) : () ),
					provider => bless( { url => 'https://10.0.0.5:8200', name => 'mgmt-vault' }, $class ) );
				FakeSafe::stop();
				is( scalar( init_calls($r) ), 0, 'never calls init' );
				is( $r->{result}, 0, 'fails' );
				ok( ( grep { /could not check/ && /\Q$other\E/ } @{ $r->{messages} } ), 'says which check did not finish' )
					or diag join( "\n", @{ $r->{messages} } );
			};
		}
		subtest "$mode mode refuses the other mode's copy through safe ($class)" => sub {
			FakeSafe::start( $other => { data => { key1 => 'OLD' } } );
			my $r = drive( ( $holder ? ( params => holder_params(), allow_prompts => 0 ) : () ),
				provider => bless( { url => 'https://10.0.0.5:8200', name => 'mgmt-vault' }, $class ) );
			FakeSafe::stop();
			is( $r->{result}, 0, 'fails' );
			ok( ( grep { /already holds/ && /\Q$other\E/ } @{ $r->{messages} } ), 'says the old copy is there' );
		};
	}

	for my $case ( [ denied => 'denied' ], [ failed => 'failed' ] ) {
		my ( $label, $answer ) = @$case;
		subtest "init refuses when the check for an old copy is $label ($class)" => sub {
			FakeSafe::start( $DEST => $answer );
			my $r = drive( provider => bless( { url => 'https://10.0.0.5:8200', name => 'mgmt-vault' }, $class ) );
			FakeSafe::stop();
			is( scalar( init_calls($r) ), 0, 'never calls init' );
			is( $r->{result}, 0, 'fails' );
			ok( ( grep { /could not check/ && /may already hold/ } @{ $r->{messages} } ), 'says a copy may be there' )
				or diag join( "\n", @{ $r->{messages} } );
			ok( !( grep {/403|Errors|permission/} @{ $r->{messages} } ), 'never echoes what safe said' );
		};
	}
	subtest "init refuses an old copy it finds, and passes a path that holds none ($class)" => sub {
		FakeSafe::start( $DEST => { data => { key1 => 'OLD' } } );
		my $r = drive( provider => bless( { url => 'https://10.0.0.5:8200', name => 'mgmt-vault' }, $class ) );
		is( $r->{result}, 0, 'fails' );
		ok( ( grep {/already holds/} @{ $r->{messages} } ), 'says the old copy is there' );

		FakeSafe::start( 'secret/lab/openbao/vault/seal/init-preflight' => 'denied' );
		$r = drive( provider => bless( { url => 'https://10.0.0.5:8200', name => 'mgmt-vault' }, $class ) );
		FakeSafe::stop();
		ok( !( grep { /could not check|already holds/ } @{ $r->{messages} } ), 'finds nothing at an empty path' );
		ok( ( grep {/did not accept a test write/} @{ $r->{messages} } ), 'and goes on to the test write, which the fake safe refuses' );
	};
}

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
	ok( $r->{self}{initialized}, 'tells post-deploy that the cluster is initialized' );
	no_secret_in( 'nothing printed or logged holds a secret', $r->{printed}, @{ $r->{messages} } );
};

subtest 'what safe init says after a non-zero exit is shown without any share or the root token' => sub {
	my $r = drive( init_rc => 1, init_err => "unseal failed with $SHARES[2] while using token $ROOT" );
	no_secret_in( 'nothing logged holds a secret', @{ $r->{messages} } );
	ok( ( grep {/safe said: unseal failed with .* while using token /} @{ $r->{messages} } ), 'still shows the rest of the message' );
};

# --- whether init may prompt -------------------------------------------------------------

subtest 'a direct init prompts only from a terminal' => sub {
	my $self = bless { env => MockEnv->new }, 'Genesis::Hook::Addon::Openbao::Init';
	open( my $saved, '<&', \*STDIN ) or die "cannot save STDIN: $!";
	open( STDIN, '<', '/dev/null' ) or die "cannot reopen STDIN: $!";
	is( $self->_may_prompt, 0, 'does not prompt when stdin is not a terminal' );
	SKIP: {
		my $tty;
		skip 'no terminal to test with', 1 unless open( $tty, '<', '/dev/tty' ) && -t $tty;
		open( STDIN, '<&', $tty ) or die "cannot reopen STDIN: $!";
		is( $self->_may_prompt, 1, 'prompts when stdin is a terminal' );
	}
	open( STDIN, '<&', $saved ) or die "cannot restore STDIN: $!";
	$self->{allow_prompts} = 0;
	is( $self->_may_prompt, 0, 'a caller that says no wins' );
};

# --- holder mode -----------------------------------------------------------------------

sub holder_params {
	my (%over) = @_;
	return {
		seal_holders => [
			map { { name => "holder-$_", fingerprint => sprintf( '%040X', $_ ), pgp_public_key => "UFVCTElDS0VZ${_}AA==" } } 1 .. 3
		],
		seal_threshold => 2,
		%over,
	};
}

sub sys_init_calls { grep { $_->{cmd} =~ m{-X PUT .*sys/init$} } @{ $_[0]{calls} } }

subtest 'holder mode asks sys/init for PGP-encrypted shares, with the body in a private file' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 0 );
	ok( !( grep { $_->{cmd} =~ /^safe -T \S+ init\b/ } @{ $r->{calls} } ), 'makes no safe init call' );
	my @put = sys_init_calls($r);
	is( scalar @put, 1, 'sends one sys/init request' );
	ok( defined $put[0]{body}, 'curl reads the body from a file, so a large set of keys cannot fill a pipe' );
	ok( !defined $put[0]{opts}{stdin}, 'sends nothing through a stdin pipe' );
	is( sprintf( '%o', $put[0]{mode} // 0 ),     '600', 'only the operator can read the file' );
	is( sprintf( '%o', $put[0]{dir_mode} // 0 ), '700', 'only the operator can open its directory' );
	ok( !-e $put[0]{body_at}, 'the file is gone once init is done' );
	my $body = JSON::PP::decode_json( $put[0]{body} // '{}' );
	is( $body->{secret_shares},    3, 'one share per holder' );
	is( $body->{secret_threshold}, 2, 'the threshold from params' );
	is_deeply( $body->{pgp_keys}, [ map {"UFVCTElDS0VZ${_}AA=="} 1 .. 3 ], 'the holder keys in holder order' );
	ok( !( grep { /secret_shares|pgp_keys/ } @{ $put[0]{args} } ), 'the body never goes in argv' );
	ok( $put[0]{opts}{redact_output}, 'keeps the response out of the trace' );
	ok( $put[0]{opts}{redact_stderr}, 'keeps curl\'s stderr out of the trace on every Genesis build' );
	is( $r->{result}, 1, 'reports success once the ciphertexts are stored' );
};

subtest 'holder mode waits longer than an ordinary request for sys/init' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 0 );
	my ($put) = sys_init_calls($r);
	like( $put->{cmd}, qr/ -m 120 /, 'gives key generation two minutes by default' );
	local $ENV{OPENBAO_INIT_TIMEOUT} = 300;
	($put) = sys_init_calls( drive( params => holder_params(), allow_prompts => 0 ) );
	like( $put->{cmd}, qr/ -m 300 /, 'takes OPENBAO_INIT_TIMEOUT' );
};

subtest 'holder mode keeps a complete sys/init answer even when curl exits non-zero' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 0, sys_init_rc => 28 );
	is( $r->{result}, 1, 'succeeds' );
	is_deeply( [ map { $r->{provider}{store}{'secret/lab/openbao/vault/seal/handoff'}{"share$_"} } 1 .. 3 ],
		\@CIPHERS, 'stores every encrypted share' );
};

subtest 'holder mode explains a lost sys/init answer from a node that is now initialized' => sub {
	my $r = drive(
		params        => holder_params(),
		allow_prompts => 0,
		nodes         => { '10.0.1.7' => [ '{"initialized":false}', '{"initialized":true}' ] },
		sys_init_out  => '',
		sys_init_rc   => 28,
	);
	my $text = join( "\n", @{ $r->{messages} } );
	is( $r->{result}, 0, 'fails' );
	ok( $r->{self}{initialized} && $r->{self}{answer_lost}, 'tells post-deploy the cluster is initialized and its answer is lost' );
	like( $text, qr/now reports itself initialized/, 'says the node is initialized' );
	like( $text, qr/holds no data/, 'says nothing is lost with it' );
	like( $text, qr/genesis lab-openbao b delete-deployment/, 'names the recreate step' );
	no_secret_in( 'nothing printed or logged holds a secret', $r->{printed}, @{ $r->{messages} } );
};

subtest 'an OpenBAO error that echoes the root token is shown without it' => sub {
	my $r = drive(
		params        => holder_params(),
		allow_prompts => 0,
		sys_init_out  => JSON::PP->new->encode( { errors => ["could not encrypt for token $ROOT"], root_token => $ROOT } ),
	);
	is( $r->{result}, 0, 'fails' );
	no_secret_in( 'nothing logged holds the root token', @{ $r->{messages} } );
	ok( ( grep {/OpenBAO said: could not encrypt for token /} @{ $r->{messages} } ), 'still shows the error' );
};

subtest 'holder mode says to try again when a failed sys/init left the node uninitialized' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 0, sys_init_out => '', sys_init_rc => 7 );
	is( $r->{result}, 0, 'fails' );
	ok( !$r->{self}{initialized}, 'does not claim the cluster is initialized' );
	ok( ( grep {/still reports itself uninitialized/} @{ $r->{messages} } ), 'says init can run again' );
};

subtest 'holder mode keeps the root token in the safe target, through stdin' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 0 );
	my @auth = grep { $_->{cmd} =~ /^safe -T lab-openbao auth token$/ } @{ $r->{calls} };
	is( scalar @auth, 1, 'authenticates the target once' );
	like( $auth[0]{opts}{stdin} // '', qr/^\Q$ROOT\E\n?$/, 'hands the token over on stdin' );
	no_secret_in( 'no argv element holds the root token', all_argv($r) );
};

subtest 'holder mode writes the ciphertexts and the holder record to vault/seal/handoff' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 0 );
	my $handoff = $r->{provider}{store}{'secret/lab/openbao/vault/seal/handoff'};
	is_deeply( [ map { $handoff->{"share$_"} } 1 .. 3 ],       \@CIPHERS, 'share1..share3 hold the ciphertexts in holder order' );
	is_deeply( [ map { $handoff->{"holder$_"} } 1 .. 3 ],      [ map {"holder-$_"} 1 .. 3 ], 'holder1..holder3 name the holders' );
	is_deeply( [ map { $handoff->{"fingerprint$_"} } 1 .. 3 ], [ map { sprintf( '%040X', $_ ) } 1 .. 3 ], 'fingerprint1..fingerprint3 record the stated keys' );
	is( $handoff->{threshold}, 2, 'records the threshold' );
	is( $handoff->{shares},    3, 'records the share count' );
	like( $handoff->{initialized_at} // '', qr/^\d{4}-\d\d-\d\dT/, 'records when' );
};

subtest 'holder mode writes nothing to vault/seal/keys in either vault' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 0 );
	ok( !exists $r->{provider}{store}{'secret/lab/openbao/vault/seal/keys'}, 'no plain share copy in the deploying vault' );
	my @touches = grep { join( ' ', @{ $_->{args} } ) =~ m{vault/seal/keys} && $_->{op} ne 'has' } @{ $r->{provider}{calls} };
	is_deeply( [ map { $_->{args}[0] } @touches ], ['exists'], 'the only deploying-vault call on vault/seal/keys checks that it is empty' );
	ok( !( grep { $_->{cmd} =~ m{vault/seal} } @{ $r->{calls} } ), 'no command names a vault/seal path on the cluster' );
	ok( !$r->{self}{seal_keys}, 'keeps no plain share in memory' );
};

subtest 'holder mode without a terminal leaves the cluster sealed and says what to run' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 0 );
	is( scalar @{ $r->{prompts} },  0, 'prompts for nothing' );
	is( scalar @{ $r->{unsealed} }, 0, 'unseals nothing' );
	ok( ( grep {/genesis lab-openbao do unseal/} @{ $r->{messages} } ), 'names genesis <env> do unseal' );
	ok( !$r->{self}{unsealed}, 'does not claim the cluster is open' );
};

subtest 'holder mode with a terminal asks a quorum of holders and unseals' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 1, answers => [ 'HOLDERSHAREONE', 'HOLDERSHARETWO' ] );
	is( scalar @{ $r->{prompts} }, 2, 'asks for the threshold of shares' );
	is_deeply( $r->{unsealed}, [ [ 'HOLDERSHAREONE', 'HOLDERSHARETWO' ] ], 'hands them to the unseal addon' );
	ok( $r->{self}{unsealed}, 'records that the cluster is open' );
	ok( !$r->{self}{seal_keys}, 'keeps no plain share for anyone else' );
	is( $r->{result}, 1, 'reports success' );
};

subtest 'holder mode with a terminal stops asking when a holder enters nothing' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 1, answers => [ 'HOLDERSHAREONE', '' ] );
	is( scalar @{ $r->{unsealed} }, 0, 'unseals nothing without a quorum' );
	ok( ( grep {/genesis lab-openbao do unseal/} @{ $r->{messages} } ), 'names genesis <env> do unseal' );
	is( $r->{result}, 1, 'still reports init itself a success' );
};

subtest 'holder mode refuses when a handoff record already exists' => sub {
	my $p = MockProvider->new( name => 'mgmt-vault' );
	$p->{store}{'secret/lab/openbao/vault/seal/handoff'} = { share1 => 'OLDCIPHER' };
	my $r = drive( params => holder_params(), provider => $p, allow_prompts => 0 );
	is( scalar( sys_init_calls($r) ), 0, 'never calls sys/init' );
	is( $r->{result}, 0, 'fails' );
	ok( ( grep { index( $_, 'safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/handoff secret/lab/openbao/vault/seal/handoff-retired' ) >= 0 } @{ $r->{messages} } ),
		'names the command that moves the old record aside' );
};

# A copy in the other mode's place belongs to an earlier cluster just as
# much, and the unseal hook would read it for the new one. Each mode
# therefore refuses when either place holds anything.
subtest 'holder mode refuses when a plain copy from an earlier cluster exists' => sub {
	my $p = MockProvider->new( name => 'mgmt-vault' );
	$p->{store}{'secret/lab/openbao/vault/seal/keys'} = { key1 => 'OLDSHARE' };
	my $r = drive( params => holder_params(), provider => $p, allow_prompts => 0 );
	is( scalar( sys_init_calls($r) ), 0, 'never calls sys/init' );
	is( $r->{result}, 0, 'fails' );
	ok( !exists $p->{store}{'secret/lab/openbao/vault/seal/handoff'}, 'stores no handoff record beside the old copy' );
	is_deeply( $p->{store}{'secret/lab/openbao/vault/seal/keys'}, { key1 => 'OLDSHARE' }, 'leaves the old copy alone' );
	ok( ( grep { /already holds/ } @{ $r->{messages} } ), 'says the old copy is there' );
	ok( ( grep { index( $_, 'safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/keys secret/lab/openbao/vault/seal/keys-retired' ) >= 0 } @{ $r->{messages} } ),
		'names the command that moves the old copy aside, keeping every version' );
};

subtest 'default mode refuses when a handoff record from an earlier cluster exists' => sub {
	my $p = MockProvider->new( name => 'mgmt-vault' );
	$p->{store}{'secret/lab/openbao/vault/seal/handoff'} = { share1 => 'OLDCIPHER', threshold => 2 };
	my $r = drive( provider => $p );
	is( scalar( init_calls($r) ), 0, 'never calls init' );
	is( $r->{result}, 0, 'fails' );
	ok( !exists $p->{store}{'secret/lab/openbao/vault/seal/keys'}, 'stores no shares beside the old record' );
	ok( ( grep { /already holds/ } @{ $r->{messages} } ), 'says the old record is there' );
	ok( ( grep { index( $_, 'safe -T mgmt-vault move -d secret/lab/openbao/vault/seal/handoff secret/lab/openbao/vault/seal/handoff-retired' ) >= 0 } @{ $r->{messages} } ),
		'names the command that moves the old record aside' );
};

subtest 'init names every old copy it finds' => sub {
	for my $params ( undef, holder_params() ) {
		my $mode = $params ? 'holder' : 'default';
		my $p    = MockProvider->new( name => 'mgmt-vault' );
		$p->{store}{'secret/lab/openbao/vault/seal/keys'}    = { key1   => 'OLDSHARE' };
		$p->{store}{'secret/lab/openbao/vault/seal/handoff'} = { share1 => 'OLDCIPHER' };
		my $r = drive( ( $params ? ( params => $params ) : () ), provider => $p, allow_prompts => 0 );
		is( $r->{result}, 0, "fails ($mode mode)" );
		for my $leaf (qw/keys handoff/) {
			ok( ( grep { index( $_, "move -d secret/lab/openbao/vault/seal/$leaf secret/lab/openbao/vault/seal/$leaf-retired" ) >= 0 } @{ $r->{messages} } ),
				"names the move for $leaf ($mode mode)" );
		}
	}
};

subtest 'holder mode refuses before sys/init when the deploying vault is not ready' => sub {
	my $r = drive( params => holder_params(), provider => MockProvider->new( status => 'sealed' ), allow_prompts => 0 );
	is( scalar( sys_init_calls($r) ), 0, 'never calls sys/init' );
	is( $r->{result}, 0, 'fails' );
};

subtest 'a failed handoff write prints the ciphertexts once and fails' => sub {
	my $r = drive( params => holder_params(), provider => MockProvider->new( query_error => 1 ), allow_prompts => 0 );
	is( $r->{result}, 0, 'fails' );
	like( $r->{printed}, qr/\Q$_\E/, 'prints a ciphertext' ) for @CIPHERS;
	like( $r->{printed}, qr/holder-1/, 'names the holder of each one' );
	no_secret_in( 'never prints or logs the root token', $r->{printed}, @{ $r->{messages} } );
	is( scalar @{ $r->{prompts} }, 0, 'goes no further' );
};

subtest 'a root token safe cannot keep is printed once and init fails' => sub {
	my $r = drive( params => holder_params(), allow_prompts => 0, auth_rc => 1 );
	is( $r->{result}, 0, 'fails' );
	like( $r->{printed}, qr/\Q$ROOT\E/, 'prints the token, which exists nowhere else' );
	no_secret_in( 'no log message or argv element holds it', @{ $r->{messages} }, all_argv($r) );
	ok( exists $r->{provider}{store}{'secret/lab/openbao/vault/seal/handoff'}, 'still stores the ciphertexts' );
};

subtest 'an unreadable sys/init answer leaks nothing' => sub {
	for my $case ( [ 'an error', '{"errors":["permission denied"]}', 0 ], [ 'truncated JSON', qq({"keys_base64":["$CIPHERS[0]"],"root_token":"$ROOT), 0 ], [ 'a failed request', '', 7 ] ) {
		my ( $label, $out, $rc ) = @$case;
		my $r = drive( params => holder_params(), allow_prompts => 0, sys_init_out => $out, sys_init_rc => $rc );
		is( $r->{result}, 0, "fails on $label" );
		no_secret_in( "nothing printed or logged holds the root token on $label", $r->{printed}, @{ $r->{messages} } );
	}
};

subtest 'holder mode refuses a share count that does not match the holders' => sub {
	my $short = JSON::PP->new->encode( { keys_base64 => [ @CIPHERS[ 0, 1 ] ], root_token => $ROOT } );
	my $r = drive( params => holder_params(), allow_prompts => 0, sys_init_out => $short );
	is( $r->{result}, 0, 'fails' );
	no_secret_in( 'nothing printed or logged holds the root token', $r->{printed}, @{ $r->{messages} } );
};

done_testing;
