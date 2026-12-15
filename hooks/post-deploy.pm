package Genesis::Hook::PostDeploy::Openbao v1.2.0;

use v5.20;
use warnings;

# Only needed for development
BEGIN {push @INC, $ENV{GENESIS_LIB} ? $ENV{GENESIS_LIB} : $ENV{HOME}.'/.genesis/lib'}

use parent qw(Genesis::Hook::PostDeploy);

use Genesis qw/info run read_json_from/;
# Note: Service::Vault is a Genesis framework module for safe CLI interactions.
# It works with OpenBAO unchanged since the APIs are compatible.
use Service::Vault;
use JSON::PP;
use File::Basename qw(dirname);

require(dirname(__FILE__) . '/_seal_custody.pm');

# init - Initialize the hook {{{
sub init {
	my ($class, %ops) = @_;
	my $obj = $class->SUPER::init(%ops);
	$obj->check_minimum_genesis_version('3.2.0');
	return $obj;
}
# }}}

# perform - Main hook execution {{{
sub perform {
	my ($self) = @_;

	# Only proceed if deployment was successful
	unless ($ENV{GENESIS_DEPLOY_RC} == 0) {
		info("#R{Deployment failed} - skipping post-deploy actions");
		return $self->done(1);
	}

	info("");
	info("#M{$ENV{GENESIS_ENVIRONMENT}} OpenBAO deployed successfully!");
	info("");

	# Ensure safe target exists for this environment. On fresh deploys
	# the target may not exist yet until BOSH node discovery creates it.
	$self->_ensure_target();

	# Determine vault state via JSON status (exit code is non-zero when
	# sealed or uninitialized, so we parse the output regardless).
	my ($status_out) = run({ stderr => 0 },
		'safe', '-T', $ENV{GENESIS_ENVIRONMENT}, 'vault', 'status', '-format=json'
	);

	if (!$status_out) {
		# The env may have no safe target yet, or a stale one (IP changed
		# after delete/redeploy). _auto_init_if_needed asks the nodes
		# themselves, which BOSH lists.
		info("Could not reach OpenBAO at current target");
	} elsif ($status_out =~ /"initialized"\s*:\s*false/) {
		info("OpenBAO is #Y{uninitialized}");
	} elsif ($status_out =~ /"sealed"\s*:\s*true/) {
		info("OpenBAO is currently #Y{sealed} - unsealing is required to access secrets");
		# Every node gets the pre-deploy keys straight through its own
		# sys/unseal. Unsealing only the safe target and then reading the
		# stored keys back through it fails, because a lone unsealed node
		# forwards reads to an active node that does not exist yet.
		my $keys = $self->_predeploy_seal_keys;
		if (@$keys) {
			info("Found unseal keys from pre-deploy, unsealing every node with them...");
		} else {
			info("No pre-deploy seal keys found - looking for the deploying-vault backup, then asking for them");
		}
		$self->_show_manual_instructions unless $self->_unseal_all_nodes($keys);
	} else {
		info("OpenBAO is currently #G{unsealed} - checking the remaining Raft nodes");
		$self->_unseal_all_nodes($self->_predeploy_seal_keys);
	}

	# Check if this is the first deployment and auto-initialize if needed.
	# A fresh cluster left uninitialized fails the deploy, so the operator
	# learns of it from the exit code and not only from a line of output.
	$self->_auto_init_if_needed() or return $self->done(0);

	# So does an initialized cluster that the deploy leaves sealed on every
	# node, outside holder mode.
	$self->_check_sealed_end() or return $self->done(0);

	# Setup doomsday approle if vault is initialized and unsealed
	$self->_setup_doomsday_approle();

	info(
		"\nFor details about the deployment, run:\n".
		"  #G{genesis info $ENV{GENESIS_ENVIRONMENT}}\n"
	);

	return $self->done(1);
}

# }}}
sub _show_manual_instructions {
	info(
		"\nUnable to automatically unseal OpenBAO.".
		"\nIf this is a #Y{new deployment}, you need to initialize it first:\n".
		"  #G{genesis do $ENV{GENESIS_ENVIRONMENT} -- init}".
		"\nIf this is an #Y{existing deployment}, you need to unseal it manually:\n".
		"  #G{genesis do $ENV{GENESIS_ENVIRONMENT} -- unseal}\n"
	)
}

# _setup_doomsday_approle - give doomsday read-only credentials in exodus {{{
# The role lives in the deployed OpenBAO, and its credentials are written to
# this environment's exodus data in the deploying vault, where the doomsday
# kit and `genesis lookup --exodus` read them, as the vault kit does.
# Genesis rewrites that exodus data on every deploy, so a fresh secret_id is
# minted each time, and every earlier secret_id of the role is destroyed
# first, so at most one is ever valid.  Every secret goes to safe on stdin.
sub _setup_doomsday_approle {
	my ($self) = @_;
	my $name = $ENV{GENESIS_ENVIRONMENT};

	# Check if vault is initialized and unsealed
	my ($status_out, $status_rc) = run({ stderr => 0 },
		'safe', '-T', $name, 'vault', 'status'
	);

	# Parse status to check if initialized and unsealed
	return unless $status_rc == 0;
	return if $status_out =~ /Initialized\s+false/;
	return if $status_out =~ /Sealed\s+true/;

	# Check if we can authenticate (need to be authenticated to create approles)
	my ($auth_check, $auth_rc) = run({ stderr => 0 },
		'safe', '-T', $name, 'auth', 'status'
	);

	unless ($auth_rc == 0) {
		info("Skipping doomsday approle setup - not authenticated with OpenBAO");
		return;
	}

	my $provider = eval {$self->env->vault};
	unless ($provider) {
		my $err = ($@ || 'no deploying vault is configured for this environment') =~ s/\s+/ /gr;
		info("Skipping doomsday approle setup - could not resolve the deploying vault to store its credentials in: $err");
		return;
	}
	my $exodus_base = $ENV{GENESIS_EXODUS_BASE} // $self->env->exodus_base;
	(my $exodus_path = $exodus_base) =~ s{/+$}{};

	info("");
	info("Setting up doomsday monitoring approle...");

	# Enable approle auth if not already enabled. Retried with a bounded
	# backoff - see _enable_approle_with_retry.
	my ($enable_out, $enable_ok) = $self->_enable_approle_with_retry;

	if ($enable_ok) {
		info("#G{[ok]} AppRole auth enabled");
	} else {
		info("#Y{WARNING:} Could not enable approle auth: $enable_out");
		return;
	}

	# Check if doomsday approle already exists with credentials in exodus
	my ($list_out, $list_rc) = run({ stderr => 0 },
		'safe', '-T', $name, 'vault', 'list', '-format=json', 'auth/approle/role'
	);
	my $roles = $list_rc == 0 && $list_out ? eval {JSON::PP::decode_json($list_out)} : undef;
	if (ref($roles) eq 'ARRAY' && grep {$_ eq 'doomsday'} @$roles) {
		if ($provider->has($exodus_path, 'doomsday_approle_id')
			&& $provider->has($exodus_path, 'doomsday_approle_secret')) {
			info("#G{[ok]} Doomsday approle already exists with credentials in exodus");
			return;
		}
	}

	# Create doomsday read-only policy
	info("Creating doomsday read-only policy...");

	my $policy = <<'EOF';
# Read-only access for doomsday monitoring
path "sys/health" {
	capabilities = ["read"]
}

path "sys/seal-status" {
	capabilities = ["read"]
}

path "sys/host-info" {
	capabilities = ["read"]
}

path "sys/mounts" {
	capabilities = ["read", "list"]
}

path "sys/auth" {
	capabilities = ["read", "list"]
}

# Allow listing all paths to discover what's available
path "*" {
	capabilities = ["list"]
}

# Read-only access to all secrets
path "secret/*" {
	capabilities = ["read", "list"]
}

path "secret/data/*" {
	capabilities = ["read", "list"]
}

path "secret/metadata/*" {
	capabilities = ["read", "list"]
}
EOF

	my (undef, $policy_rc) = run({ stdin => $policy, stderr => '&1' },
		'safe', '-T', $name, 'vault', 'policy', 'write', 'doomsday', '-'
	);

	unless ($policy_rc == 0) {
		info("#R{ERROR:} Failed to create doomsday policy");
		return;
	}
	info("#G{[ok]} Doomsday policy created");

	# Create doomsday approle.  safe set would read the role back and rewrite
	# every field, so the role is written natively.
	info("Creating doomsday approle...");

	my ($create_out, $create_rc) = run({ stderr => '&1' },
		'safe', '-T', $name, 'vault', 'write',
		'auth/approle/role/doomsday',
		'secret_id_ttl=0',
		'token_num_uses=0',
		'token_ttl=1h',
		'token_max_ttl=24h',
		'secret_id_num_uses=0',
		'policies=doomsday'
	);

	unless ($create_rc == 0) {
		info("#R{ERROR:} Failed to create doomsday approle: %s", ($create_out // '') =~ s/\s+/ /gr);
		return;
	}

	# Get role ID
	my ($role_id, $role_rc) = run({ stderr => 0, redact_output => 1 },
		'safe', '-T', $name, 'get', 'auth/approle/role/doomsday/role-id:role_id'
	);
	$role_id = defined($role_id) ? $role_id =~ s/^\s+|\s+$//gr : '';

	unless ($role_rc == 0 && $role_id ne '') {
		info("#R{ERROR:} Failed to get doomsday role ID");
		return;
	}

	# The secret_ids never expire, so destroy every earlier one before
	# minting the next.  The accessors can't authenticate, so they may appear
	# on argv.
	my @accessors = _doomsday_secret_id_accessors($name);
	unless (defined($accessors[0])) {
		info("#R{ERROR:} Failed to list the doomsday approle's secret IDs: %s", $accessors[1]);
		return;
	}
	shift @accessors;
	for my $accessor (@accessors) {
		unless (_destroy_doomsday_secret_id($name, $accessor)) {
			info("#R{ERROR:} Failed to destroy an earlier doomsday secret ID (accessor %s), so no new one was minted", $accessor);
			return;
		}
	}
	info("#G{[ok]} Destroyed %d earlier doomsday secret ID(s)", scalar(@accessors)) if @accessors;

	# Generate secret ID
	my ($secret_out, $secret_rc) = run({ stderr => 0, redact_output => 1 },
		'safe', '-T', $name, 'vault', 'write', '-format=json', '-f', 'auth/approle/role/doomsday/secret-id'
	);
	my $minted = $secret_rc == 0 ? eval {JSON::PP::decode_json($secret_out)} : undef;
	my $data = ref($minted) eq 'HASH' && ref($minted->{data}) eq 'HASH' ? $minted->{data} : {};
	my ($secret_id, $secret_accessor) = @{$data}{qw/secret_id secret_id_accessor/};

	unless (length($secret_id // '') && length($secret_accessor // '')) {
		info("#R{ERROR:} Failed to generate doomsday secret ID");
		return;
	}

	# Store in exodus, each secret through stdin
	info("Storing doomsday approle credentials in exodus...");

	my ($id_rc, $id_err) = _set_secret_on_stdin($provider, $exodus_path, 'doomsday_approle_id', $role_id);
	my ($store_rc, $store_err) = $id_rc == 0
		? _set_secret_on_stdin($provider, $exodus_path, 'doomsday_approle_secret', $secret_id,
			"doomsday_approle_secret_accessor=$secret_accessor")
		: ($id_rc, $id_err);

	if ($store_rc == 0) {
		info("#G{#\@{+} Doomsday approle created successfully!}");
		info("  Credentials stored in exodus at: #C{%s} in the deploying vault #M{%s}", $exodus_path, $provider->url // '');
		info("  - doomsday_approle_id");
		info("  - doomsday_approle_secret");
		info("  - doomsday_approle_secret_accessor");
	} else {
		$store_err =~ s/\s+/ /g;
		info("#R{ERROR:} Failed to store doomsday credentials in exodus: %s", $store_err || "safe exited $store_rc");
		# Nobody holds the new secret ID, so don't leave it valid
		if (_destroy_doomsday_secret_id($name, $secret_accessor)) {
			info("  Destroyed the doomsday secret ID that could not be stored");
		} else {
			info("  #Y{WARNING:} Could not destroy the doomsday secret ID that could not be stored (accessor %s)", $secret_accessor);
		}
	}
}
# }}}

# _set_secret_on_stdin - write one secret value to a provider through stdin {{{
# Extra key=value pairs, which must not be secret, go in the same write.
# Returns the exit code and the error text.
sub _set_secret_on_stdin {
	my ($provider, $path, $key, $value, @pairs) = @_;
	my (undef, $rc, $err) = $provider->query(
		{stdin => $value, stderr => 0, redact_output => 1},
		'set', $path, "$key\@-", @pairs
	);
	return ($rc, $err // '');
}
# }}}

# _doomsday_secret_id_accessors - accessors of every doomsday secret_id {{{
# Returns (1, @accessors), or (undef, $error) when they can't be listed.
# A list with nothing in it is not an error, though bao and vault both
# print an empty JSON object, {}, and exit 2 for it. safe turns that exit 2
# into its own exit 1 and says "!! exit status 2" on stderr, so an empty
# object counts as an empty list only beside an exit 2 from the engine,
# whether it comes straight back or through safe. Older vault builds said
# "No value found" instead.
sub _doomsday_secret_id_accessors {
	my ($name) = @_;
	my ($out, $rc, $err) = run({ stderr => 0 },
		'safe', '-T', $name, 'vault', 'list', '-format=json', 'auth/approle/role/doomsday/secret-id'
	);
	my $text = join(' ', grep {defined} $out, $err);
	return (1) if $rc != 0 && $text =~ /No value found/i;
	my $list = eval {JSON::PP::decode_json($out // '')};
	my $engine_exit_2 = $rc == 2 || ($rc == 1 && ($err // '') =~ /^!! exit status 2$/m);
	return (1) if $engine_exit_2 && ref($list) eq 'HASH' && !%$list;
	$list = undef unless $rc == 0;
	return (1, grep {defined && !ref && /\S/} @$list) if ref($list) eq 'ARRAY';
	$text =~ s/\s+/ /g;
	return (undef, $text =~ /\S/ ? $text : "safe exited $rc");
}
# }}}

# _destroy_doomsday_secret_id - destroy one secret_id by its accessor {{{
sub _destroy_doomsday_secret_id {
	my ($name, $accessor) = @_;
	my (undef, $rc) = run({ stderr => 0 },
		'safe', '-T', $name, 'vault', 'write', 'auth/approle/role/doomsday/secret-id-accessor/destroy',
		"secret_id_accessor=$accessor"
	);
	return $rc == 0;
}
# }}}

# _enable_approle_with_retry - enable approle auth with a bounded readiness gate {{{
# Immediately after a fresh deploy, `auth status` can already succeed while
# the bloc-vault is still settling underneath it (e.g. Raft leader election
# not yet complete), so `vault auth enable approle` can fail transiently
# even though a retry moments later would succeed (seen on drgao). Retry
# with a short backoff capped at ~30s total before giving up; this remains
# non-fatal either way, same as before.
sub _enable_approle_with_retry {
	my ($self) = @_;

	my @backoff = (2, 4, 8, 16); # seconds between attempts; sums to ~30s
	my $enable_out = '';

	for (my $attempt = 0; ; $attempt++) {
		# stderr is merged so that the "already in use" answer, which exits
		# non-zero, is seen.  The arguments go to safe as they are, so no
		# shell redirect belongs among them.
		($enable_out) = run({ stderr => '&1' },
			'safe', '-T', $ENV{GENESIS_ENVIRONMENT}, 'vault', 'auth', 'enable', 'approle'
		);
		$enable_out //= '';

		return ($enable_out, 1)
			if $enable_out =~ /Success\! Enabled approle auth method/ || $enable_out =~ /path is already in use/;

		last if $attempt >= @backoff;

		my $wait = $backoff[$attempt];
		info("  #Y{!} AppRole auth not ready yet, retrying in ${wait}s...");
		$self->_backoff_sleep($wait);
	}

	return ($enable_out, 0);
}
# }}}

sub _backoff_sleep {
	my ($self, $seconds) = @_;
	sleep($seconds);
}

# _node_ips - IPs of the deployment's nodes, one per VM {{{
# Asks BOSH through the env's own connection, as every other hook does, so
# it needs no ~/.bosh/config alias for the director. A VM that BOSH gives no
# IP for is listed as undef. Returns undef when BOSH cannot list the VMs.
sub _node_ips {
	my ($self) = @_;
	my ($vms, $rc) = eval { read_json_from($self->env->bosh->execute('vms', '--json')) };
	return undef if $@ || $rc || ref($vms) ne 'HASH';
	my @rows = eval { grep { ref($_) eq 'HASH' } @{ $vms->{Tables}[0]{Rows} } };
	return undef unless @rows;
	return [ map { ref($_->{ips}) eq 'ARRAY' ? $_->{ips}[0] : $_->{ips} } @rows ];
}

# }}}

sub _ensure_target {
	my ($self) = @_;

	# Check if the target already works. A sealed or uninitialized node
	# still prints its status, though safe exits non-zero for it; no output
	# means the target is missing or unreachable.
	my ($check_out) = run({ stderr => 0 },
		'safe', '-T', $ENV{GENESIS_ENVIRONMENT}, 'vault', 'status', '-format=json'
	);
	return if $check_out;

	# Discover OpenBAO VMs via BOSH and create the safe target
	my $ips = $self->_node_ips or return;

	eval {
		my @ips = grep {$_} @$ips;

		# Naming the cluster must not make it safe's current target, which
		# Genesis checks before every command.
		my $fallback = eval { $self->env->vault->name };
		foreach my $ip (@ips) {
			my ($target_rc, $current) = Genesis::Hook::_seal_custody::Openbao::name_target(
				sub { run(@_) }, $ENV{GENESIS_ENVIRONMENT}, Genesis::Hook::_seal_custody::Openbao::node_url($ip), $fallback
			);
			next unless $target_rc == 0;
			info("#Y{!} Could not make the deploying vault safe's current target again. Run #G{safe target %s} before the next genesis command.", $fallback // '<deploying vault>')
				unless defined $current;
			last;
		}
	};
}

# _node_initialized - whether one node says it is initialized {{{
# Asks the node's own unauthenticated sys/init, as init does. Returns 1 or
# 0, or undef when the node does not answer.
sub _node_initialized {
	my ($self, $ip) = @_;
	my @curl = ('curl', '-sk');
	push @curl, split(' ', $ENV{CURLOPTS}) if $ENV{CURLOPTS};
	push @curl, ('-m', $ENV{TIMEOUT} // 3, Genesis::Hook::_seal_custody::Openbao::node_url($ip) . '/v1/sys/init');
	my ($out, $rc) = run({ stderr => 0 }, @curl);
	return undef unless $rc == 0 && $out;
	my $answer = eval { JSON::PP::decode_json($out) };
	return undef unless ref($answer) eq 'HASH' && exists $answer->{initialized};
	return $answer->{initialized} ? 1 : 0;
}

# }}}

# _cluster_fresh - whether no node of the cluster is initialized {{{
# Followers of a new Raft cluster report themselves uninitialized until
# the leader is unsealed and they join it, so one uninitialized node says
# nothing about the rest. The cluster is fresh only when every node answers
# that it is not initialized, the rule init itself applies. Returns 1 for
# fresh, 0 when any node is initialized, and undef when it cannot tell,
# because BOSH lists no nodes or a node has no IP or does not answer.
sub _cluster_fresh {
	my ($self) = @_;
	my $ips = $self->_node_ips or return undef;
	my ($initialized, $unknown) = (0, 0);
	for my $ip (@$ips) {
		my $answer = $ip ? $self->_node_initialized($ip) : undef;
		if    (!defined $answer) { $unknown++ }
		elsif ($answer)          { $initialized++ }
	}
	return 0 if $initialized;
	return undef if $unknown;
	return 1;
}

# }}}

# _auto_init_if_needed - initialize a new cluster after its first deploy {{{
# Returns false when the cluster is fresh and still uninitialized after
# this, or when init's answer was lost, so that nothing can ever unseal
# the cluster. Either fails the deploy. Every other outcome, including one
# it cannot see into, returns true, after a warning where one is due.
sub _auto_init_if_needed {
	my ($self) = @_;

	# Check if vault is initialized (target is already established by _ensure_target)
	my ($status_out) = run({ stderr => 0 },
		'safe', '-T', $ENV{GENESIS_ENVIRONMENT}, 'vault', 'status'
	);
	my $uninitialized = ($status_out // '') =~ /Initialized\s+false/;

	# With no answer through safe, which is the case for any fresh env
	# whose nodes safe has no target for yet, ask the nodes themselves.
	unless ($status_out) {
		my $fresh = $self->_cluster_fresh;
		unless (defined($fresh)) {
			info("#Y{!} Could not tell whether OpenBAO is initialized: BOSH listed no nodes, or a node did not answer.");
			info("If this is its first deploy, initialize it with: #G{genesis %s do init}", $ENV{GENESIS_ENVIRONMENT});
			return 1;
		}
		$uninitialized = $fresh;
	}

	if ($uninitialized) {
		info("");
		info("Detected #Y{uninitialized OpenBAO} - running automatic initialization...");

		# Load and run the init addon. It may prompt holders for their shares
		# only when the deploy itself may prompt.
		require $self->{kit}->path('hooks/addon-init~i.pm');
		my $init_hook = Genesis::Hook::Addon::Openbao::Init->init(
			kit => $self->{kit},
			env => $self->{env},
			script => 'init',
			args => [],
			allow_prompts => $self->{interactive} ? 1 : 0,
		);

		my $init_rc = $init_hook->perform();

		# Init sets initialized once the cluster holds its new shares. After
		# that a second init is refused, so a failure is never a reason to
		# initialize again, and any shares init kept still open the nodes.
		if (!$init_rc && !$init_hook->{initialized}) {
			# A cluster that is still fresh cannot store anything, though
			# BOSH deployed it. When a node is initialized, this may be a
			# follower that has not joined yet, so it is only a warning.
			if ($self->_cluster_fresh) {
				info("#R{ERROR:} OpenBAO is deployed but not initialized, because init did not run, as described above.");
				info("No node can serve requests until it is. Fix what init reported, then run: #G{genesis %s do init}", $ENV{GENESIS_ENVIRONMENT});
				return 0;
			}
			info("#R{ERROR:} Automatic initialization failed");
			info("You can initialize manually with: #G{genesis %s do init}", $ENV{GENESIS_ENVIRONMENT});
			return 1;
		}

		# A lost answer took the only copy of the shares with it, so the
		# cluster is dead whatever its nodes answer later, and no override
		# changes that. The recovery init printed is the only one, and
		# unseal cannot help.
		if (!$init_rc && $init_hook->{answer_lost}) {
			info("#R{ERROR:} OpenBAO is initialized, but it can never be unsealed, because init's answer never reached the kit.");
			info("Recreate it on fresh disks, as init described above.");
			return 0;
		}

		if ($init_rc) {
			info("#G{#@{+} OpenBAO initialized successfully!}");
		} else {
			info("#Y{!} OpenBAO is initialized, but init reported a problem after that, as described above.");
		}

		# Init keeps the shares it made in memory, and nothing reads them back
		# from the cluster, which never holds a copy.
		my $shares = $init_hook->{seal_keys};
		if (ref($shares) eq 'ARRAY' && @$shares) {
			info("");
			info("Unsealing every node of the newly initialized OpenBAO...");
			$self->_unseal_all_nodes($shares, 'init');
		} elsif (!$init_hook->{unsealed}) {
			info("");
			info("OpenBAO is initialized and still sealed.");
			info("Unseal it with: #G{genesis %s do unseal}", $ENV{GENESIS_ENVIRONMENT});
		}
	}
	return 1;
}
# }}}

# _check_sealed_end - fail a deploy that leaves every node sealed {{{
# An initialized cluster whose every node is sealed serves nothing, though
# BOSH deployed it. In holder mode the holders unseal it after the deploy,
# so a sealed end is normal there, and this returns 1 at once. Otherwise,
# when no unseal has run in this deploy, which happens when safe could not
# reach the cluster, every node that answers gets the pre-deploy keys first. When every
# node still answers sealed, and one is initialized, this says why the kit
# used no key, names the next step, and returns 0, which fails the deploy.
#
# Every other end returns 1, after a warning where one is due:
#   - a node is unsealed, which may lead followers that are still joining;
#   - no node is initialized, which _auto_init_if_needed has judged;
#   - BOSH lists no nodes, or a node does not answer, so the kit cannot tell;
#   - the deploying vault is this cluster, which Genesis core unseals in
#     its own post-deploy step, before it runs this hook, on every build,
#     so the kit has nothing to add when that unseal left it sealed;
#   - the operator set OPENBAO_DEPLOY_SEALED, for a site whose keys are
#     unsealed by hand outside holder mode, or
#     OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY, which says the same.
#
# A cluster whose init answer was lost never reaches this check, because
# _auto_init_if_needed has already failed the deploy.
sub _check_sealed_end {
	my ($self) = @_;
	return 1 if $self->_holder_mode;

	my $state = $self->_cluster_seal_state;
	if ($state && !$state->{unsealed} && $state->{initialized} && !$self->{unseal_outcome}) {
		info("");
		info("Every OpenBAO node is #Y{sealed} - unsealing every node...");
		$self->_unseal_all_nodes($self->_predeploy_seal_keys);
		$state = $self->_cluster_seal_state;
	}
	return 1 if $state && $state->{unsealed};

	my $name = $ENV{GENESIS_ENVIRONMENT};
	unless ($state && !$state->{silent}) {
		info("#Y{!} Could not tell whether every OpenBAO node is unsealed: BOSH listed no nodes, or a node did not answer.");
		info("Check the nodes with #G{genesis %s do status}, and unseal a sealed one with #G{genesis %s do unseal}", $name, $name);
		return 1;
	}
	return 1 unless $state->{initialized};

	my $outcome = $self->{unseal_outcome} // {};
	if (($outcome->{none} // '') eq 'deploying_vault_is_cluster') {
		info("#Y{!} Every OpenBAO node is sealed. The deploying vault is this OpenBAO, so the kit takes no key from it, and the unseal that Genesis runs for its own secrets vault before this hook did not open it.");
		info("Unseal it with: #G{genesis %s do unseal}", $name);
		return 1;
	}

	info("");
	my $let_through = _sealed_end_override();
	info("%s OpenBAO is deployed, but every node is sealed, so it cannot serve requests.",
		$let_through ? '#Y{!}' : '#R{ERROR:}');
	info("The kit %s.", _no_key_reason($outcome));
	if (($outcome->{none} // '') eq 'both_copies') {
		info("Retire the earlier cluster's copy, keeping every version, with #G{%s} or #G{%s}.", @{ $outcome->{retire} });
		info("Then unseal it with: #G{genesis %s do unseal}", $name);
	} else {
		info("Unseal it with: #G{genesis %s do unseal}", $name);
	}
	if ($let_through) {
		info("%s is set, so the deploy succeeds with the cluster sealed.", $let_through);
		return 1;
	}
	info("A site whose keys are unsealed by hand can let a deploy end sealed with #C{OPENBAO_DEPLOY_SEALED=yes}.");
	return 0;
}

# _sealed_end_override - the variable that lets a deploy end sealed {{{
# OPENBAO_DEPLOY_SEALED allows only that. OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY
# lifts pre-deploy's refusals, and every one of those leaves post-deploy
# without a usable key, so it already means that the keys are entered by
# hand, and it allows a sealed end too. Returns the name of the variable
# that is set, or undef.
sub _sealed_end_override {
	for my $var (qw/OPENBAO_DEPLOY_SEALED OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY/) {
		return $var if ($ENV{$var} // '') =~ /\A(?:1|y|yes|true)\z/i;
	}
	return undef;
}
# }}}

# _no_key_reason - why the unseal opened no node, from its key_outcome {{{
# Completes "The kit ...". Names paths and counts, and never a key.
sub _no_key_reason {
	my ($outcome) = @_;
	my ($none, $path) = ($outcome->{none} // '', $outcome->{path} // 'vault/seal/keys');
	my $failed = ($outcome->{failed} // '') eq 'denied' ? 'the vault denied the read' : 'the read did not finish';
	my $source = $outcome->{source} // '';
	if ($source eq 'handed' || $source eq 'backup') {
		my $keys = sprintf('the %d unseal keys %s', $outcome->{count} // 0,
			$source eq 'backup' ? "at $path" : ($outcome->{origin} // '') eq 'init' ? 'that init made' : 'that pre-deploy handed over');
		# Nodes that were still starting answer sealed by now, though no key
		# reached them, and the same keys may still open them.
		return "had $keys, but no node answered while it unsealed, so no key reached a node"
			if defined($outcome->{answered}) && !$outcome->{answered};
		# Keys that init made a moment ago are this cluster's. A stored copy
		# that opens nothing may be one an earlier cluster left.
		return "gave every node $keys, and no node opened with them"
			. (($outcome->{origin} // '') eq 'init' ? '' : ', so they may belong to an earlier cluster');
	}
	return sprintf('used no unseal key, because the deploying vault holds both unseal keys at %s and a handoff record at %s. '.
		'One of them belongs to an earlier cluster, and the kit cannot tell which', $path, $outcome->{handoff})
		if $none eq 'both_copies';
	return sprintf('used no unseal key, because it could not check for a handoff record at %s beside the unseal keys at %s, '.
		'because %s', $outcome->{handoff}, $path,
		($outcome->{failed} // '') eq 'denied' ? 'the vault denied the read' : 'the check did not finish')
		if $none eq 'handoff_unchecked';
	return 'used no unseal key, because it cannot tell whether the deploying vault is this OpenBAO, '.
		'and it never takes a key from the cluster it unseals'
		if $none eq 'cluster_unknown';
	return sprintf('used no unseal key, because it could not read the unseal keys at %s, because %s', $path, $failed)
		if $none eq 'unreadable';
	return sprintf('used no unseal key, because the deploying vault holds none at %s', $path)
		if $none eq 'absent';
	return sprintf('used no unseal key, because the deploying vault holds no unseal keys at %s, only a handoff record at %s, '.
		'which says the seal holders named there keep the shares, while params.seal_holders is not set for this environment',
		$path, $outcome->{handoff})
		if $none eq 'handoff_only';
	return sprintf('used no unseal key, because the copy at %s holds no usable key', $path)
		if $none eq 'unusable';
	return 'used no unseal key, because it could not reach the deploying vault'
		if $none eq 'no_vault';
	return 'used no unseal key, as described above';
}
# }}}

# _holder_mode - whether params.seal_holders is set, as init decides {{{
sub _holder_mode {
	my ($self) = @_;
	return defined(scalar eval { $self->env->lookup('params.seal_holders', undef) }) ? 1 : 0;
}
# }}}

# _cluster_seal_state - how many nodes are unsealed, initialized, and silent {{{
# Asks each node BOSH lists for its own unauthenticated sys/seal-status.
# Returns { unsealed, initialized, silent } as counts, where silent counts
# a node with no IP or no answer, or undef when BOSH cannot list the nodes.
sub _cluster_seal_state {
	my ($self) = @_;
	my $ips = $self->_node_ips or return undef;
	my %count = (unsealed => 0, initialized => 0, silent => 0);
	for my $ip (@$ips) {
		my $status = $ip ? $self->_node_seal_status($ip) : undef;
		unless ($status) {
			$count{silent}++;
			next;
		}
		$count{initialized}++ if $status->{initialized};
		$count{unsealed}++ unless $status->{sealed};
	}
	return \%count;
}

# _node_seal_status - one node's sys/seal-status answer, or undef {{{
sub _node_seal_status {
	my ($self, $ip) = @_;
	my @curl = ('curl', '-sk');
	push @curl, split(' ', $ENV{CURLOPTS}) if $ENV{CURLOPTS};
	push @curl, ('-m', $ENV{TIMEOUT} // 3, Genesis::Hook::_seal_custody::Openbao::node_url($ip) . '/v1/sys/seal-status');
	my ($out, $rc) = run({ stderr => 0 }, @curl);
	return undef unless $rc == 0 && $out;
	my $answer = eval { JSON::PP::decode_json($out) };
	return undef unless ref($answer) eq 'HASH' && exists($answer->{sealed}) && exists($answer->{initialized});
	return $answer;
}
# }}}
# }}}

# _predeploy_seal_keys - the seal keys the pre-deploy hook saved {{{
# pre-deploy writes one key per line to GENESIS_PREDEPLOY_DATAFILE. Returns
# an arrayref of the well-formed keys, possibly empty, and never logs a value.
sub _predeploy_seal_keys {
	my ($self) = @_;
	my $file = $ENV{GENESIS_PREDEPLOY_DATAFILE};
	return [] unless $file && -s $file;
	open(my $fh, '<', $file) or return [];
	my @keys = grep { /^[A-Za-z0-9+\/=]+\z/ } map { s/^\s+|\s+$//gr } <$fh>;
	close($fh);
	return \@keys;
}
# }}}

# _unseal_all_nodes - run the unseal addon so every Raft node is unsealed {{{
# The safe target only reaches one node, and each Raft HA node keeps its own
# sealed barrier, so a fresh deploy or a rolling update leaves the peers sealed
# even when the targeted node is open. The unseal addon enumerates the nodes
# through BOSH and unseals each one through its own API, using the keys
# handed in here when there are any, and the second argument says where
# they came from, 'init' or, by default, 'pre-deploy'. Failure is reported,
# never fatal. Returns 1 when every node ends up unsealed, else 0.
#
# What the addon found out about the keys, its key_outcome, is kept as
# unseal_outcome for _check_sealed_end, which also reads it as the sign that
# this deploy has tried an unseal. Handed keys carry their origin there.
sub _unseal_all_nodes {
	my ($self, $keys, $origin) = @_;
	my $unseal_hook;
	my $ok = eval {
		require $self->{kit}->path('hooks/addon-unseal~u.pm');
		$unseal_hook = Genesis::Hook::Addon::Openbao::Unseal->init(
			kit => $self->{kit},
			env => $self->{env},
			script => 'unseal',
			args => [],
			seal_keys => $keys // [],
			allow_prompts => $self->{interactive} ? 1 : 0,
		);
		$unseal_hook->perform();
	};
	$self->{unseal_outcome} = (ref($unseal_hook) && ref($unseal_hook->{key_outcome}) eq 'HASH')
		? { %{ $unseal_hook->{key_outcome} } } : {};
	$self->{unseal_outcome}{origin} = $origin // 'pre-deploy'
		if ($self->{unseal_outcome}{source} // '') eq 'handed';
	if ($@) {
		info("#Y{WARNING:} Could not verify the remaining OpenBAO nodes: $@");
		info("You can unseal them with: #G{genesis do $ENV{GENESIS_ENVIRONMENT} -- unseal}");
		return 0;
	}
	return $ok ? 1 : 0;
}
# }}}

1;

# vim: set ts=2 sw=2 sts=2 noet fdm=marker foldlevel=1:
