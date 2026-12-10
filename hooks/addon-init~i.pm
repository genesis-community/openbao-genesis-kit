package Genesis::Hook::Addon::Openbao::Init v1.2.0;

use v5.20;
use warnings;    # Genesis min perl version is 5.20

# Only needed for development
BEGIN { push @INC, $ENV{GENESIS_LIB} ? $ENV{GENESIS_LIB} : $ENV{HOME} . '/.genesis/lib' }

use Genesis qw/bail info run read_json_from/;
use Genesis::UI qw/prompt_for_password/;

use parent qw(Genesis::Hook::Addon);
use JSON::PP;
use Digest::SHA qw(sha256_hex);
use File::Basename qw(dirname);
use POSIX qw(strftime);

require(dirname(__FILE__) . '/_seal_custody.pm');

# Options for every run() that can carry a share or the root token. Stderr
# is kept apart, and the options ask every Genesis build to keep both
# output streams out of the trace and out of any error message it builds
# from them, but the builds honor different options. Genesis 3.2.0 honors
# redact_output only, and it writes stderr to the trace whatever the
# options say. Later builds without commit 314a44d0 honor redact_output
# and redact_stderr. A build with 314a44d0 honors neither, and conceals
# both streams for redact => 1 or output => 'conceal'. So a share or the
# root token travels only on stdout or stdin, never on stderr, and that
# keeps it out of the trace on all three.
my %SECRET_RUN = ( stderr => 0, redact => 1, redact_output => 1, redact_stderr => 1, output => 'conceal' );

sub init {
	my $class = shift;
	my $obj   = $class->SUPER::init(@_);
	$obj->check_minimum_genesis_version('3.2.0');
	return $obj;
}

sub cmd_details {
	return
		"Initialize a new OpenBAO cluster, making its unseal shares and initial root token.\n"
	. "This should only be done once per deployment.\n"
	. "No share is ever kept inside the cluster it unseals. By default the shares\n"
	. "go to the deploying vault at <secrets_base>vault/seal/keys. With\n"
	. "params.seal_holders, each share is encrypted to its holder's PGP key and\n"
	. "only the ciphertexts are kept, at <secrets_base>vault/seal/handoff.\n"
	. "Init refuses before it starts when the deploying vault cannot take them.\n";
}

sub perform {
	my ($self) = @_;
	my $env = $self->env;

	info("");

	my $holders   = $env->lookup('params.seal_holders');
	my $threshold = $env->lookup('params.seal_threshold');
	if ( my @errors = Genesis::Hook::Openbao::SealCustody::seal_holder_errors( $holders, $threshold ) ) {
		info("#R{Refusing to initialize OpenBAO:} the seal holder params are not usable.");
		info( "  - %s", $_ ) for @errors;
		return $self->done(0);
	}

	# Find the OpenBAO nodes
	my ( $out, $rc ) = read_json_from( $env->bosh->execute( 'vms', '--json' ) );
	bail("Failed to get VM information from BOSH") unless $out;

	my @rows = grep { ref($_) eq 'HASH' } @{ $out->{Tables}[0]{Rows} || [] };
	bail("No OpenBAO VMs found in deployment") unless @rows;

	# Every node must answer and still be uninitialized. Initializing one
	# node of a cluster whose peers are initialized would start a second
	# cluster, and its shares would replace the shares of the first. A node
	# that does not answer may be an initialized peer that is down, so init
	# waits for it instead of guessing.
	my ( $ip, @ips, @initialized, @silent );
	for my $row (@rows) {
		my $node = ref( $row->{ips} ) eq 'ARRAY' ? $row->{ips}[0] : $row->{ips};
		my $name = $row->{instance} // $node // 'an OpenBAO VM';
		unless ($node) { push @silent, "$name (no IP)"; next }
		push @ips, $node;
		my $state = $self->_node_initialized($node);
		if    ( !defined $state ) { push @silent, $node }
		elsif ($state)            { push @initialized, $node }
		else                      { $ip //= $node }
	}
	if (@initialized) {
		info( "#R{Refusing to initialize OpenBAO:} node(s) %s already report themselves initialized.", join( ', ', @initialized ) );
		info( "To open an existing cluster, run #G{genesis %s do unseal} instead.", $env->name );
		return $self->done(0);
	}
	if (@silent) {
		info( "#R{Refusing to initialize OpenBAO:} node(s) %s did not answer whether they are initialized.", join( ', ', @silent ) );
		info( "Init needs every node to answer, so that it never starts a second cluster beside an initialized one. "
			. "Check them with #G{genesis %s do status}, and run init again once each one answers.", $env->name );
		return $self->done(0);
	}

	# Before any share exists, prove that the deploying vault can keep it.
	my $holder_mode = defined($holders);
	my $dest = $env->secrets_base() . ( $holder_mode ? 'vault/seal/handoff' : 'vault/seal/keys' );
	my $provider = $self->_deploying_vault_ready( $dest, \@ips ) or return $self->done(0);

	info("Attempting to #Y{initialize} OpenBAO via node $ip");
	# Naming the cluster must not leave it safe's current target: Genesis
	# checks that target before every command, so a sealed cluster there
	# stops the next one, the do unseal printed below among them.
	my $fallback = eval { $provider->name };
	my ( $target_rc, $current ) = Genesis::Hook::Openbao::SealCustody::name_target(
		sub { run(@_) }, $env->name, "https://$ip", $fallback
	);
	if ( $target_rc != 0 ) {
		info("#R{Refusing to initialize OpenBAO:} could not point the safe target #C{%s} at $ip.", $env->name);
		return $self->done(0);
	}
	info( "#Y{!} Could not make the deploying vault safe's current target again. Run #G{safe target %s} before the next genesis command.",
		$fallback // '<deploying vault>' )
		unless defined $current;

	return $holder_mode
		? $self->_init_holders( $ip, $provider, $dest, $holders, Genesis::Hook::Openbao::SealCustody::seal_threshold($threshold) )
		: $self->_init_default( $ip, $provider, $dest );
}

# _node_initialized - ask one node whether it is initialized {{{
# sys/init answers without a token. Returns 1 or 0, or undef when the node
# does not answer or answers with something else.
sub _node_initialized {
	my ( $self, $ip ) = @_;
	my $curl_opts = $ENV{CURLOPTS} // '';
	my $timeout   = $ENV{TIMEOUT}  // 3;

	my ( $out, $rc ) = run( { stderr => 0 }, "curl -sk $curl_opts -m$timeout https://$ip/v1/sys/init" );
	return undef unless $rc == 0 && $out;
	my $answer = eval { JSON::PP::decode_json($out) };
	return undef unless ref($answer) eq 'HASH' && exists $answer->{initialized};
	return $answer->{initialized} ? 1 : 0;
}
# }}}

# _health_at - the unauthenticated sys/health answer at a base URL, or undef {{{
sub _health_at {
	my ( $self, $base ) = @_;
	return undef unless defined $base;
	my $curl_opts = $ENV{CURLOPTS} // '';
	my $timeout   = $ENV{TIMEOUT}  // 3;
	my ( $out, $rc ) = run( { stderr => 0 }, "curl -sk $curl_opts -m$timeout $base/v1/sys/health" );
	return undef unless $rc == 0 && $out;
	my $answer = eval { JSON::PP::decode_json($out) };
	return ref($answer) eq 'HASH' ? $answer : undef;
}
# }}}

# _deploying_vault_ready - prove the deploying vault can keep the shares {{{
# It must resolve to an address that is not this cluster, report itself
# initialized, unsealed, and authenticated, hold nothing at $dest or at the
# other mode's seal path yet, and accept a write under
# <secrets_base>vault/seal/. The address test comes first, so no probe is
# ever written into this cluster. When the kit cannot
# tell whether the deploying vault is this cluster, init refuses, because
# the safe side for init is to make no share at all. Returns the provider,
# or undef after explaining the refusal.
sub _deploying_vault_ready {
	my ( $self, $dest, $nodes ) = @_;

	my $provider = eval { $self->vault };
	unless ($provider) {
		my $err = _one_line( $@ || 'none is configured for this environment' );
		return $self->_refuse("no deploying vault answers for this environment ($err).");
	}
	my $url = eval { $provider->url } // 'the deploying vault';

	my $is_cluster = Genesis::Hook::Openbao::SealCustody::deploying_vault_is_cluster(
		$self->env, scalar( eval { $provider->url } ),
		nodes  => [ @{ $nodes // [] } ],
		health => sub { $self->_health_at(@_) },
	);
	return $self->_refuse(
		"the deploying vault at #M{$url} is this OpenBAO, and the kit never keeps a share inside the cluster it unseals."
	) if $is_cluster;
	return $self->_refuse(
		"the kit cannot tell whether the deploying vault at #M{$url} is this OpenBAO, because its address does not "
		. "resolve or no node address is known."
	) unless defined $is_cluster;

	my $status = eval { $provider->status };
	$status = 'unreachable - ' . _one_line($@) unless defined $status;
	return $self->_refuse("the deploying vault at #M{$url} is not ready ($status).")
		unless $status eq 'ok';

	# Either mode's copy belongs to an earlier cluster, and the unseal hook
	# reads the plain copy first, so a copy at the other mode's path stops
	# init as surely as one at its own. A check that did not finish may
	# hide a copy that is there, so it refuses as a copy would.
	# Service::Vault's has() reads a failed check as nothing stored in
	# Genesis 3.2.0, so SealCustody checks instead.
	my $base  = $self->env->secrets_base();
	my @paths = ( $dest, grep { $_ ne $dest } map { $base . "vault/seal/$_" } qw/keys handoff/ );
	my @held;
	for my $path (@paths) {
		my ( $exists, $failed ) = Genesis::Hook::Openbao::SealCustody::secret_exists( $provider, $path );
		return $self->_refuse(
			"could not check #C{$path} in the deploying vault at #M{$url}, because "
			. ( $failed eq 'denied' ? 'the vault denied the read' : 'the check did not finish' )
			. ". It may already hold the shares of a cluster that still exists, so init will not write any. Run init "
			. "with a token that can read #C{$path}, or check that the vault answers."
		) unless defined $exists;
		push @held, $path if $exists;
	}
	if (@held) {
		my $target = ( eval { $provider->name } // '' ) || '<deploying-vault-target>';
		my @moves  = map {
			my $moved = Genesis::Hook::Openbao::SealCustody::safe_path($_);
			"#G{safe -T $target move -d $moved $moved-retired}"
		} @held;
		return $self->_refuse(
			"the deploying vault at #M{$url} already holds " . join( ' and ', map {"#C{$_}"} @held )
			. ". Those may be the only shares of a cluster that still exists, so init will not replace them or make "
			. "new ones beside them. If that cluster is gone for good, move "
			. ( @held > 1 ? 'each old copy' : 'the old copy' ) . " aside first with " . join( ' and ', @moves )
			. ", keeping every version."
		);
	}

	my $probe = $self->env->secrets_base() . 'vault/seal/init-preflight';
	my $wrote = eval {
		$provider->set_path( $probe, { checked_at => strftime( '%Y-%m-%dT%H:%M:%SZ', gmtime ), checked_by => 'openbao init' } );
		1;
	};
	return $self->_refuse("the deploying vault at #M{$url} did not accept a test write at #C{$probe}.")
		unless $wrote;

	# The probe holds no secret, but it has served its purpose, so every
	# version of it goes. A failure here does not stop init.
	my ( undef, $rm_rc ) = eval { $provider->query( { stderr => 0 }, 'delete', '-f', '-a', '-D', $probe ) };
	info( "#Y{!} Could not remove the test write at #C{%s}. It holds no secret, and #G{safe rm -f -a -D %s} removes it.", $probe, $probe )
		unless defined($rm_rc) && $rm_rc == 0;

	return $provider;
}
# }}}

# _init_default - safe init, with the shares kept in the deploying vault {{{
sub _init_default {
	my ( $self, $ip, $provider, $dest ) = @_;
	my $name = $self->env->name;

	# --no-persist keeps safe from writing the shares into the new cluster,
	# and --json gives the kit a result to parse rather than text to scrape.
	# safe prints the result before it unseals and mounts, so a non-zero
	# exit can still carry shares that must not be lost.
	info("Initializing OpenBAO cluster...");
	my ( $out, $rc, $err ) = run( {%SECRET_RUN}, 'safe', '-T', $name, 'init', '--no-persist', '--json' );

	my $result = _json_object($out);
	my $listed = ref($result) eq 'HASH' && ref( $result->{seal_keys} ) eq 'ARRAY' ? $result->{seal_keys} : [];
	my @shares = grep { defined($_) && !ref($_) && /\A[A-Za-z0-9+\/=]+\z/ } @$listed;
	unless ( @shares && @shares == @$listed ) {
		info( "#R{x} safe init exited %d without a result the kit can read.", $rc // -1 );
		info("  Its output is withheld, because it may hold a share or the root token.");
		info( "  Check the cluster with #G{safe -T %s status} before trying again.", $name );
		return $self->done(0);
	}
	my $root = ref($result) eq 'HASH' ? $result->{root_token} : undef;

	# From here on the cluster is initialized, and a second init is refused.
	$self->{initialized} = 1;

	unless ( $self->_store_shares( $provider, $dest, \@shares ) ) {
		$self->_print_shares_once( \@shares );
		return $self->done(0);
	}

	info(
		"#G{+} Stored %d unseal share(s) in the deploying vault at #M{%s} (#C{%s}), and none in the new cluster.",
		scalar(@shares), $provider->url // '', $dest
	);
	info( "  The root token is saved in the safe target #C{%s}.", $name );

	# post-deploy hands these to the unseal addon, so every node is opened
	# without reading anything back from the cluster.
	$self->{seal_keys} = \@shares;

	if ( $rc != 0 ) {
		info( "#Y{!} safe init exited %d after the cluster was initialized and its shares were stored.", $rc );
		my $said = _one_line( _scrub( $err // '', @shares, $root ) );
		info( "  safe said: %s", $said ) if length $said;
		info( "  Finish opening the cluster with #G{genesis %s do unseal}.", $name );
		return $self->done(0);
	}

	info("#G{OpenBAO initialized successfully!}");
	return $self->done(1);
}
# }}}

# _init_holders - sys/init with each share encrypted to its holder {{{
# safe has no option for PGP keys, so the kit asks the node itself, with the
# request body on curl's stdin. OpenBAO returns each share encrypted to its
# holder's key, so no plain share exists anywhere, the kit's memory included.
# The ciphertexts go to the deploying vault at <secrets_base>vault/seal/handoff,
# a different path from vault/seal/keys, so nothing that expects a plain
# share ever tries to unseal with one.
sub _init_holders {
	my ( $self, $ip, $provider, $dest, $holders, $threshold ) = @_;
	my $name  = $self->env->name;
	my $count = scalar(@$holders);

	info( "Initializing OpenBAO cluster with %d holder-encrypted share(s), %d needed to unseal...", $count, $threshold );
	my $body = JSON::PP->new->canonical->encode( {
		secret_shares    => $count,
		secret_threshold => $threshold,
		pgp_keys         => [ map { $_->{pgp_public_key} } @$holders ],
	} );

	# The body holds only public keys, but a set of them can pass the size
	# of a pipe buffer, and a stdin pipe that is written in full before
	# curl starts then never drains. curl reads it from a file instead, in
	# a directory only the operator can open, and the file goes when the
	# request is done.
	my ( $body_dir, $body_file ) = _private_file($body);
	unless ($body_file) {
		$self->_refuse("could not write the sys/init request to a private temporary file.");
		return $self->done(0);
	}

	# Making and encrypting the shares can take a while on a small VM, and
	# an answer lost to a timeout cannot be asked for again, so this request
	# gets far longer than an ordinary one.
	my $curl_opts = $ENV{CURLOPTS} // '';
	my $timeout   = $ENV{OPENBAO_INIT_TIMEOUT} || 120;
	my @curl = ( 'curl', '-sk' );
	push @curl, split( ' ', $curl_opts ) if $curl_opts;
	push @curl, ( '-m', $timeout, '-X', 'PUT', '--data-binary', "\@$body_file", "https://$ip/v1/sys/init" );
	my ( $out, $rc ) = run( {%SECRET_RUN}, @curl );
	unlink $body_file;
	rmdir $body_dir;

	my $result  = _json_object($out);
	my $listed  = ref($result) eq 'HASH' && ref( $result->{keys_base64} ) eq 'ARRAY' ? $result->{keys_base64} : [];
	my @ciphers = grep { defined($_) && !ref($_) && /\A[A-Za-z0-9+\/=]+\z/ } @$listed;
	my $root    = ref($result) eq 'HASH' && defined( $result->{root_token} ) && !ref( $result->{root_token} ) ? $result->{root_token} : '';
	# A complete answer is kept whatever curl's exit code says, because the
	# node cannot be asked for it again.
	unless ( @ciphers == $count && @ciphers == @$listed && length($root) ) {
		my @errors = ref($result) eq 'HASH' && ref( $result->{errors} ) eq 'ARRAY' ? @{ $result->{errors} } : ();
		info( "#R{x} sys/init on %s did not return %d encrypted share(s) and a root token (curl exited %d).", $ip, $count, $rc );
		info( "  OpenBAO said: %s", _one_line( _scrub( join( '; ', grep { defined && !ref } @errors ), $root ) ) ) if @errors;
		info("  The rest of the answer is withheld, because it may hold the root token.");
		$self->_explain_lost_init( $ip );
		return $self->done(0);
	}

	# From here on the cluster is initialized, and a second init is refused.
	$self->{initialized} = 1;

	# safe keeps the root token in its target, as safe init does. The token
	# goes on stdin, and safe stores it without needing the cluster unsealed.
	my ( undef, $auth_rc ) = run( { %SECRET_RUN, stdin => "$root\n" }, 'safe', '-T', $name, 'auth', 'token' );
	my $token_kept = $auth_rc == 0;

	my %record = (
		threshold      => $threshold,
		shares         => $count,
		initialized_at => strftime( '%Y-%m-%dT%H:%M:%SZ', gmtime ),
		( map { ( 'holder' . ( $_ + 1 ) => $holders->[$_]{name}, 'fingerprint' . ( $_ + 1 ) => uc( $holders->[$_]{fingerprint} ) ) } 0 .. $count - 1 ),
	);
	my $stored = $self->_store_shares( $provider, $dest, \@ciphers, 'share' )
		&& eval { $provider->set_path( $dest, \%record ); 1 };

	unless ($stored) {
		info( "#R{x} The deploying vault did not keep the handoff record at #C{%s}.", $dest );
		$self->_print_once(
			"The encrypted shares are printed below, once, and this is the only copy. Each one opens only with its holder's key."
			. " Hand each to its holder, or store them outside this cluster, now.",
			map { sprintf( "Share %d for %s (%s): %s", $_ + 1, $holders->[$_]{name}, uc( $holders->[$_]{fingerprint} ), $ciphers[$_] ) } 0 .. $count - 1
		);
	}
	unless ($token_kept) {
		info( "#R{x} safe could not keep the root token in the target #C{%s}.", $name );
		$self->_print_once(
			"The root token is printed below, once, and this is the only copy. OpenBAO cannot make another, so store it now.",
			"Initial Root Token: $root"
		);
	}
	return $self->done(0) unless $stored && $token_kept;

	info(
		"#G{+} Stored %d holder-encrypted share(s) in the deploying vault at #M{%s} (#C{%s}).",
		$count, $provider->url // '', $dest
	);
	info( "  The root token is saved in the safe target #C{%s}.", $name );
	info("#G{OpenBAO initialized successfully!} It stays sealed until %d holders unseal it.", $threshold);

	# A quorum of holders can open the cluster now, but only from a terminal.
	unless ( $self->_may_prompt ) {
		info("");
		info( "Each holder decrypts their share with #C{base64 -d | gpg -d}. Then, with %d of them, run:", $threshold );
		info( "  #G{genesis %s do unseal}", $name );
		return $self->done(1);
	}

	info("");
	info( "Ask %d holders to decrypt their shares with #C{base64 -d | gpg -d} and enter them below.", $threshold );
	my @shares;
	while ( @shares < $threshold ) {
		my $share = $self->_prompt_share( sprintf( "  Decrypted share %d of %d: ", @shares + 1, $threshold ) );
		last unless defined($share) && length($share);
		$share =~ s/^\s+|\s+$//g;
		if ( $share !~ /\A[A-Za-z0-9+\/=]+\z/ ) {
			info("  #Y{!} That does not look like a decrypted share, so it was not used.");
			next;
		}
		push @shares, $share;
	}
	if ( @shares < $threshold ) {
		info( "#Y{!} Only %d of %d shares were entered, so the cluster stays sealed.", scalar(@shares), $threshold );
		info( "  Unseal it with the holders through #G{genesis %s do unseal}.", $name );
		return $self->done(1);
	}

	if ( $self->_unseal_with( \@shares ) ) {
		$self->{unsealed} = 1;
		info("#G{+} OpenBAO is unsealed.");
	} else {
		info( "#Y{!} The cluster is not fully unsealed. Finish with the holders through #G{genesis %s do unseal}.", $name );
	}
	return $self->done(1);
}
# }}}

# _explain_lost_init - say what a failed sys/init left behind {{{
# Asks the node again. When it is now initialized, its shares and root token
# went out in an answer the kit never got, and OpenBAO cannot make them
# again. The cluster is brand new and holds no data, so the way back is a
# fresh cluster on new disks.
sub _explain_lost_init {
	my ( $self, $ip ) = @_;
	my $name  = $self->env->name;
	my $state = $self->_node_initialized($ip);

	if ( !defined $state ) {
		info( "  #Y{!} %s does not answer now, so the kit cannot tell whether it was initialized.", $ip );
		info( "  Check it with #G{curl -sk https://%s/v1/sys/init} before running init again.", $ip );
		return;
	}
	unless ($state) {
		info( "  %s still reports itself uninitialized, so no share was made, and init can run again.", $ip );
		return;
	}

	$self->{initialized} = 1;
	$self->{answer_lost} = 1;
	info( "  #R{x} %s now reports itself initialized, but its answer never reached the kit.", $ip );
	info("  The encrypted shares and the root token went out in that answer, and OpenBAO cannot make them again,");
	info("  so this cluster can never be unsealed. It is brand new and holds no data, so nothing is lost with it.");
	info("  Recreate it on fresh disks, and then run init again:");
	info( "    #G{genesis %s b delete-deployment}", $name );
	info( "    #G{genesis %s deploy}", $name );
	info( "    #G{genesis %s do init}", $name );
	return;
}
# }}}

# _private_file - write text to a new 0600 file in a new 0700 directory {{{
# Returns the directory and the file, or an empty list when either fails.
sub _private_file {
	my ($text) = @_;
	require File::Temp;
	require Fcntl;
	my $dir = eval { File::Temp::tempdir( 'openbao-init-XXXXXXXX', TMPDIR => 1, CLEANUP => 0 ) } or return ();
	chmod 0700, $dir;
	my $file = "$dir/sys-init.json";
	my $fh;
	unless ( sysopen( $fh, $file, Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL(), 0600 ) ) {
		rmdir $dir;
		return ();
	}
	my $ok = print {$fh} $text;
	$ok = close($fh) && $ok;
	unless ($ok) {
		unlink $file;
		rmdir $dir;
		return ();
	}
	return ( $dir, $file );
}
# }}}

# _may_prompt - whether this run may ask holders for their shares {{{
# post-deploy passes allow_prompts, which is false under -y or without a
# terminal. A direct `genesis <env> do init` may prompt from a terminal.
sub _may_prompt {
	my ($self) = @_;
	return $self->{allow_prompts} ? 1 : 0 if exists $self->{allow_prompts};
	return -t STDIN ? 1 : 0;
}
# }}}

sub _prompt_share { my ( $self, $label ) = @_; return prompt_for_password($label) }

# _unseal_with - hand decrypted shares to the unseal addon {{{
# The addon submits them to every node's own sys/unseal, waits for a leader,
# and creates the secret mount a holder-mode cluster still lacks. Returns 1
# when every node ends up unsealed.
sub _unseal_with {
	my ( $self, $shares ) = @_;
	my $kit = $self->{kit} // $self->kit;
	my $ok = eval {
		require $kit->path('hooks/addon-unseal~u.pm');
		Genesis::Hook::Addon::Openbao::Unseal->init(
			kit           => $kit,
			env           => $self->env,
			script        => 'unseal',
			args          => [],
			seal_keys     => $shares,
			allow_prompts => 1,
		)->perform;
	};
	if ($@) {
		info( "#Y{!} The unseal addon failed: %s", _one_line($@) );
		return 0;
	}
	return $ok ? 1 : 0;
}
# }}}

# _store_shares - write shares to the deploying vault and check them {{{
# Each share goes to safe on stdin, never in argv. The whole set is then
# read back and compared by SHA-256 digest. Returns 1 only when every share
# reads back unchanged.
sub _store_shares {
	my ( $self, $provider, $path, $shares, $prefix ) = @_;
	$prefix //= 'key';
	my $url = $provider->url // 'the deploying vault';

	for my $i ( 0 .. $#$shares ) {
		my $key = $prefix . ( $i + 1 );
		my ( undef, $rc ) = eval {
			$provider->query( { %SECRET_RUN, stdin => $shares->[$i] }, 'set', $path, "$key\@-" );
		};
		if ( $@ || !defined($rc) || $rc != 0 ) {
			info( "#R{x} Could not write #C{%s:%s} to the deploying vault at #M{%s}.", $path, $key, $url );
			return 0;
		}
	}

	# Read back out of every Genesis log: Genesis's own get can trace the
	# parsed secret.
	my ($back) = Genesis::Hook::Openbao::SealCustody::read_secret( $provider, $path );
	for my $i ( 0 .. $#$shares ) {
		my $key   = $prefix . ( $i + 1 );
		my $value = ref($back) eq 'HASH' ? $back->{$key} : undef;
		next if defined($value) && !ref($value) && sha256_hex($value) eq sha256_hex( $shares->[$i] );
		info( "#R{x} #C{%s:%s} did not read back unchanged from the deploying vault at #M{%s}.", $path, $key, $url );
		return 0;
	}
	return 1;
}
# }}}

# _print_shares_once - the last copy, when the deploying vault failed {{{
# Never prints the root token, which safe keeps in its target.
sub _print_shares_once {
	my ( $self, $shares ) = @_;
	info("#R{The deploying vault did not keep the unseal shares.}");
	$self->_print_once(
		"They are printed below, once, and this is the only copy. Store them outside this cluster now, then write them to the deploying vault.",
		map { sprintf( "Unseal Key %d: %s", $_ + 1, $shares->[$_] ) } 0 .. $#$shares
	);
}
# }}}

# _print_once - print secret lines once, to the terminal and never to a log {{{
sub _print_once {
	my ( $self, $why, @lines ) = @_;
	info("");
	info("#R{$why}");
	info( "#C{%s}", "=" x 60 );
	print "$_\n" for @lines;
	info( "#C{%s}", "=" x 60 );
}
# }}}

# _refuse - explain why init will not start {{{
sub _refuse {
	my ( $self, $why ) = @_;
	info("#R{Refusing to initialize OpenBAO:} $why");
	info("  No share has been made yet, so nothing is lost. Fix that and run init again.");
	return undef;
}
# }}}

# _json_object - the JSON object in a command's output, or undef {{{
sub _json_object {
	my ($out) = @_;
	return undef unless defined($out) && $out =~ /(\{.*\})/s;
	my $data = eval { JSON::PP::decode_json($1) };
	return ref($data) eq 'HASH' ? $data : undef;
}
# }}}

# _scrub - remove every given secret from a piece of text {{{
sub _scrub {
	my ( $text, @secrets ) = @_;
	for my $secret ( grep { defined && length } @secrets ) {
		$text =~ s/\Q$secret\E/<redacted>/g;
	}
	return $text;
}
# }}}

sub _one_line { my $t = shift // ''; $t =~ s/\s+/ /g; $t =~ s/^ | $//g; return $t }

1;

# vim: set ts=2 sw=2 sts=2 noet fdm=marker foldlevel=1:
