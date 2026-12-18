package Genesis::Hook::PreDeploy::Openbao v2.0.1;

use v5.20;
use warnings;

# Only needed for development
BEGIN {push @INC, $ENV{GENESIS_LIB} ? $ENV{GENESIS_LIB} : $ENV{HOME}.'/.genesis/lib'}

use parent qw(Genesis::Hook);

use Genesis qw/info run mkfile_or_fail/;
use JSON::PP;
use File::Basename qw(dirname);
# Note: Service::Vault is a Genesis framework module for safe CLI interactions.
# It works with OpenBAO unchanged since the APIs are compatible.
use Service::Vault;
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
# Reads the unseal keys for post-deploy unsealing, and refuses a deploy that
# would leave an initialized cluster with no copy of its shares anywhere.
#
# Earlier kit versions kept the shares inside the cluster they unseal.
# This kit never takes a share from there to unseal the cluster, and it
# reads the in-cluster copy only to compare digests in memory, so before a
# deploy it checks that a copy outside the cluster exists: the keys under
# secrets_base in the deploying vault, or a handoff record that says
# holders keep them. An initialized cluster with neither stops here, while
# the in-cluster copy can still be read and copied out, and the message
# names the exact safe command.
sub perform {
	my ($self) = @_;
	my $env = $self->env;

	$env->notify(" #iu{pre-deploy}: Retrieving unseal keys for post-deploy unsealing");

	my $base    = eval { $env->secrets_base() };
	my $service = eval { $env->secrets_store->service };
	my @ips     = $self->_node_ips;
	my @health  = grep { defined }
		map { $self->_health(Genesis::Hook::_seal_custody::Openbao::node_url($_)) } @ips;
	my $initialized = grep { _true($_->{initialized}) } @health;
	my $unsealed    = grep { _true($_->{initialized}) && defined($_->{sealed}) && !_true($_->{sealed}) } @health;

	# A cluster is fresh only when every node says it is uninitialized, or
	# when this is the first deploy. After a deploy, a node that does not
	# answer may be an initialized one the bastion cannot reach, so the
	# cluster counts as unknown, and every refusal below treats unknown as
	# initialized.
	# An exodus record that could not be read counts as a deploy behind
	# this environment.
	my $silent   = scalar(@ips) - scalar(@health);
	my $deployed = ($initialized || (@ips && !$silent)) ? 1 : $self->_deployed_before;
	my $state    = $initialized ? 'initialized'
		: (@ips && !$silent) ? 'fresh'
		: (!defined($deployed) || $deployed) ? 'unknown'
		: 'fresh';
	my $exodus = (eval { $env->exodus_mount . $env->exodus_slug }) // 'this environment\'s exodus record';
	my $before = defined($deployed)
		? 'this environment has been deployed before'
		: 'the kit could not read this environment\'s exodus record, so it counts the environment as deployed before';
	my $unknown_why = !@ips
		? "$before, and the kit found no node addresses in the ".
		  'manifest, so it cannot tell whether the cluster is initialized'
		: !@health
		? "$before, and no node of this cluster answered sys/health, ".
		  'so the kit cannot tell whether the cluster is initialized'
		: "$before, and $silent node(s) of this cluster did not answer ".
		  'sys/health while none of the others is initialized, so the kit cannot tell whether the cluster is initialized';
	my @unknown_advice = (
		(defined($deployed) ? () : (
		[ 'Deploy with a token that can read %s in the deploying vault, or check that the vault answers. '.
		  'A record there means an earlier deploy finished.', $exodus ])),
		[ 'Check that the bastion reaches every node with %s, and deploy again once each one answers.',
		  'genesis ' . $env->name . ' do status' ],
		[ 'BOSH reattaches the persistent disks to the VMs it recreates, so a cluster whose VMs are gone can come '.
		  'back initialized. Only a cluster whose persistent disks were deleted has nothing left to keep.' ],
	);

	my $is_cluster = $service ? $self->_deploying_vault_is_cluster($service) : undef;

	# Only Genesis core can unseal a cluster that is its own deploying vault,
	# and it does that only by its own rule, so the kit defers to Genesis
	# exactly when that rule holds and the running Genesis unseals every
	# node. Any other proof that the deploying vault is this cluster leaves
	# the restarted nodes with nobody to unseal them.
	if ($is_cluster) {
		my $genesis_unseals = $self->_genesis_unseals($service);
		if ($genesis_unseals && _genesis_unseals_every_node()) {
			info(
				'[[  - >>the deploying vault is this OpenBAO at one of its static IPs, so Genesis core '.
				'reads its unseal keys before the deploy and unseals it after; the kit reads nothing from it'
			);
			return $self->done(1);
		}
		info('[[  - >>the deploying vault is this OpenBAO, so the kit reads no unseal keys from it');
		return $self->done(1) if $state eq 'fresh';
		return $self->_refuse($unknown_why, @unknown_advice) if $state eq 'unknown';

		return $self->_refuse(
			'this cluster is initialized, the deploying vault is this OpenBAO, and the running Genesis unseals '.
			'its own secrets vault with one safe unseal, which may reach only one node, so the rest of the '.
			'cluster may stay sealed after the deploy',
			[ 'Upgrade Genesis on the bastion to a build that unseals every node of its secrets vault, which is '.
			  'Genesis commit 3881533f or later, and deploy again.' ],
		) if $genesis_unseals;

		my $setting = eval { $env->lookup('genesis.unseal_vault_after_deploy', undef) };
		my $url     = (eval { $service->url }) // 'the deploying vault';
		my $off     = defined($setting) && !Genesis::Hook::_seal_custody::Openbao::_true($setting);
		return $self->_refuse(
			'this cluster is initialized, the deploying vault is this OpenBAO, and Genesis will not unseal it after the deploy',
			$off
				? ( [ 'Genesis core unseals its own secrets vault after a deploy, but '.
				      'genesis.unseal_vault_after_deploy is false for this environment.' ],
				    [ 'Remove that setting, or set it to true, and Genesis unseals this cluster after the deploy '.
				      'when the deploying vault\'s address is one of the cluster\'s static IPs. Otherwise use the '.
				      'override below.' ] )
				: ( [ 'Genesis core unseals its own secrets vault after a deploy only when one of this kit\'s '.
				      'static IPs is an address of that vault, and the deploying vault at %s is reached through '.
				      'another address, such as a load balancer, openbao_domain, or openbao.bosh.', $url ],
				    [ 'Give the deploying vault a node\'s static IP as its address, so that Genesis unseals this '.
				      'cluster after the deploy.' ] ),
		);
	}

	# When the kit cannot tell, it reads nothing, and it refuses to deploy an
	# initialized cluster, because the safe side for a deploy is to stop
	# while the in-cluster copy can still be copied out.
	unless (defined $is_cluster) {
		info(
			'[[  - #Yr{#@{!} warning} >>the kit cannot tell whether the deploying vault is this OpenBAO, '.
			'so it reads no unseal keys from it'
		);
		return $self->done(1) if $state eq 'fresh';
		return $self->_refuse($unknown_why, @unknown_advice) if $state eq 'unknown';
		return $self->_refuse_without_outside_copy($base, $service, $unsealed,
			'the kit cannot check the deploying vault for a copy outside the cluster');
	}

	return $self->_refuse($unknown_why, @unknown_advice) if $state eq 'unknown';

	my $path = defined($base) ? $base . 'vault/seal/keys' : undef;
	my ($data, $failed) = defined($path) ? $self->_read_secret($service, $path) : ();
	return $self->_refuse_unread($path, $failed, $state) if $failed && $state ne 'fresh';
	my $report = Genesis::Hook::_seal_custody::Openbao::seal_key_report($data);
	my $keys   = $report->{keys};
	info(
		'[[  - #Yr{#@{!} warning} >>%s at %s cannot unseal anything, because its value is empty or not a key',
		join(', ', @{ $report->{bad} }), $path
	) if @{ $report->{bad} };

	if (@$keys) {
		# A handoff record beside the plain copy means one of them belongs
		# to an earlier cluster. A sealed node reports no cluster_id, and its
		# threshold and share count can rule a copy out but never in, so the
		# kit cannot tell which is this cluster's. The plain keys then go to
		# no one, since the unseal after the deploy would send them to this
		# cluster before any holder is asked, and the holders or an operator
		# unseal it. A check that does not finish may hide a record.
		my $handoff = $base . 'vault/seal/handoff';
		my ($beside, $beside_failed) = Genesis::Hook::_seal_custody::Openbao::secret_exists($service, $handoff);
		return $self->_refuse_unless_holders($state, sprintf(
			'the kit could not check for a handoff record at %s, because %s. A record there would mean the keys at '.
			'%s belong to an earlier cluster',
			$handoff, $beside_failed eq 'denied' ? 'the vault denied the read' : 'the check did not finish', $path
		), 'so it hands none of them to the unseal after deployment') unless defined $beside;
		if ($beside) {
			my $target = eval { $service->name };
			return $self->_refuse_unless_holders($state, sprintf(
				'the deploying vault holds unseal keys at %s and also a handoff record at %s. One of them belongs to '.
				'an earlier cluster, and the kit cannot tell which',
				$path, $handoff
			), 'so it hands no keys to the unseal after deployment, and the seal holders or an operator unseal the cluster', [
				'Retire the earlier cluster\'s copy, keeping every version, with #G{%s} or #G{%s}.',
				Genesis::Hook::_seal_custody::Openbao::retire_command($target, $path),
				Genesis::Hook::_seal_custody::Openbao::retire_command($target, $handoff)
			]);
		}

		# An initialized cluster must be able to open with this copy alone,
		# so it has to hold at least the cluster's threshold of keys.
		if ($state eq 'initialized') {
			my $threshold = $self->_threshold(@ips);
			return $self->_refuse_without_outside_copy($base, $service, $unsealed,
				"the kit could not read its unseal threshold from sys/seal-status on any node, so it cannot check the copy at $path",
				[ 'Check that the bastion reaches the nodes with %s, and deploy again.', 'genesis ' . $env->name . ' do status' ],
			) unless $threshold;
			return $self->_refuse_without_outside_copy($base, $service, $unsealed,
				sprintf('it needs %d unseal keys, but the copy at %s holds only %d usable distinct key(s)',
					$threshold, $path, scalar(@$keys)),
				[ 'A copy that cannot reach the threshold cannot unseal the cluster once the deploy restarts it.' ],
			) if @$keys < $threshold;

			# While the cluster's own copy can still be read, every key outside
			# must be one of its keys, which catches a copy left by an earlier
			# cluster. Only digests are compared, and none is printed.
			my $source = $self->_in_cluster_copy;
			if ($source->{status} eq 'present') {
				my @stale = Genesis::Hook::_seal_custody::Openbao::unmatched_keys($data, $source->{digests});
				return $self->_refuse_without_outside_copy($base, $service, $unsealed,
					sprintf('%s in the copy at %s %s not match any key in the cluster\'s own copy at secret/vault/seal/keys',
						join(', ', @stale), $path, @stale == 1 ? 'does' : 'do'),
					[ 'The outside copy may belong to an earlier cluster, or a copy may have failed partway. A key '.
					  'that does not match cannot unseal the cluster once the deploy restarts it.' ],
				) if @stale;
				info('[[  - >>each unseal key at %s matches a key in the cluster\'s own copy', $path);
			} elsif ($source->{status} eq 'absent') {
				info('[[  - >>the cluster holds no copy of its own to compare with the keys at %s', $path);
			} else {
				info(
					'[[  - #Yr{#@{!} warning} >>the kit could not compare the keys at %s with the cluster\'s own copy, '.
					'because %s',
					$path,
					$source->{status} eq 'elsewhere'  ? 'the safe target ' . $env->name . ' does not reach this cluster' :
					$source->{status} eq 'unreadable' ? 'the read through the safe target ' . $env->name . ' did not finish' :
					'the kit could not check that the safe target ' . $env->name . ' reaches this cluster'
				);
			}
		}

		info(
			'[[  - >>found %d unseal keys at '.
			'[#C{%s}:key[1-N]] - '.
			'automatic unseal will be available after deployment',
			scalar(@$keys), $path
		);
		mkfile_or_fail($ENV{GENESIS_PREDEPLOY_DATAFILE}, join("\n", @$keys));
		return $self->done(1);
	}

	my ($handoff, $handoff_failed) = defined($base) ? $self->_read_secret($service, $base . 'vault/seal/handoff') : ();
	return $self->_refuse_unread($base . 'vault/seal/handoff', $handoff_failed, $state) if $handoff_failed && $state ne 'fresh';
	if ($handoff) {
		return $self->_refuse_unless_holders($state, sprintf(
			'the deploying vault holds no unseal keys at %s, only a handoff record at %s, which says the seal holders '.
			'named there keep the shares, but params.seal_holders is not set',
			$path, $base . 'vault/seal/handoff'
		), 'so nothing unseals the cluster after deployment', [ 'Set params.seal_holders to the holders named in that record, and they unseal the cluster after deployment.' ])
			unless $self->_holder_mode;
		info(
			'[[  - >>the shares are held by the seal holders named in the handoff record, '.
			'so the holders unseal this cluster after deployment'
		);
		return $self->done(1);
	}

	if ($state eq 'fresh') {
		info(
			'[[  - >>no unseal keys found in the deploying vault, and the cluster is not initialized yet, '.
			'so there are no shares to keep'
		);
		return $self->done(1);
	}

	return $self->_refuse_without_outside_copy($base, $service, $unsealed,
		'the deploying vault holds neither the unseal keys nor a handoff record');
}
# }}}

# _refuse - stop a deploy that would leave nobody able to unseal the cluster {{{
# Takes the reason, which completes "Refusing to deploy, because ...", and
# the paragraphs of advice, each a format and its arguments. Returns
# done(0), unless the operator set OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY, in
# which case it says so and returns done(1).
sub _refuse {
	my ($self, $why, @advice) = @_;

	if (_overridden()) {
		info(
			'[[  - #Yr{#@{!} warning} >>%s, but '.
			'OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY is set, so the deploy goes ahead and '.
			'the unseal keys must be entered by hand',
			$why
		);
		return $self->done(1);
	}

	info('[[  - #R{#@{x} error} >>Refusing to deploy, because %s.', $why);
	info('[[    >>' . $_->[0], @{$_}[1 .. $#$_]) for @advice;
	info(
		'[[    >>To deploy without a usable copy outside the cluster, set %s and enter the keys by '.
		'hand at each unseal.',
		'OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes'
	);
	return $self->done(0);
}
# }}}

# _refuse_unless_holders - stop a deploy that would leave every node sealed {{{
# Outside holder mode, an initialized cluster whose keys go to no one ends
# the deploy sealed on every node, and post-deploy fails it only after BOSH
# has restarted, and so sealed, a cluster that may be serving. This refuses
# such a deploy before BOSH runs, which the override lifts. In holder mode
# the holders unseal the cluster after the deploy, and a cluster that is
# not initialized has nothing to seal, so both only get a warning. Takes
# the state, the reason, which completes "Refusing to deploy, because ...",
# what follows from it when the deploy goes ahead, which only the warning
# says, since nothing follows a deploy that is refused, and the paragraphs
# of advice, each a format and its arguments.
sub _refuse_unless_holders {
	my ($self, $state, $why, $then, @advice) = @_;
	return $self->_refuse("this cluster is initialized, and $why, so nothing would unseal it, and a deploy would leave every node sealed", @advice)
		if $state eq 'initialized' && !$self->_holder_mode;
	info('[[  - #Yr{#@{!} warning} >>%s, %s', $why, $then);
	info('[[  - >>' . $_->[0], @{$_}[1 .. $#$_]) for @advice;
	return $self->done(1);
}
# }}}

# _holder_mode - whether params.seal_holders is set, as init decides {{{
sub _holder_mode {
	my ($self) = @_;
	return defined(scalar eval { $self->env->lookup('params.seal_holders', undef) }) ? 1 : 0;
}
# }}}

# _read_secret - read a secret from the deploying vault {{{
# Returns the secret, or undef when nothing is stored there, and a second
# value that says why the read did not finish: 'denied' when the vault
# refused it, 'failed' for anything else.  SealCustody::read_secret reads
# strictly on every Genesis build, 3.2.0 included.  What the vault said is
# never repeated, so no part of a secret or token can reach the terminal.
sub _read_secret {
	my ($self, $service, $path) = @_;
	return Genesis::Hook::_seal_custody::Openbao::read_secret($service, $path);
}
# }}}

# _refuse_unread - refuse, because a seal path could not be read {{{
sub _refuse_unread {
	my ($self, $path, $failed, $state) = @_;
	return $self->_refuse(
		sprintf('this cluster %s, and the kit could not read %s in the deploying vault, because %s',
			$state eq 'initialized' ? 'is initialized' : 'may be initialized',
			$path, $failed eq 'denied' ? 'the vault denied the read' : 'the read did not finish'),
		[ 'A copy there may exist, so the kit neither counts it as missing nor asks for it again. '.
		  'Deploy with a token that can read <secrets_base>vault/seal/ in the deploying vault, '.
		  'or check that the vault answers, and deploy again.' ],
	);
}
# }}}

# _refuse_without_outside_copy - refuse, and say how to copy the shares out {{{
# Takes the secrets base, the deploying vault, whether a node is unsealed,
# the reason, and optionally the paragraph that explains what was found,
# which replaces the default one.
#
# The copy command reads through the safe target named after the
# environment, which can point anywhere, so it is given only after that
# target reports this cluster's cluster_id and the copy it would read is
# there. Otherwise the message says what to do first.
sub _refuse_without_outside_copy {
	my ($self, $base, $service, $unsealed, $why, $found) = @_;
	my $env_name = $self->env->name;
	$why = "this cluster is initialized and $why";
	return $self->_refuse($why) if _overridden();

	my $dest = defined($base) ? $base : "secret/$env_name/openbao/";
	$dest = Genesis::Hook::_seal_custody::Openbao::safe_path($dest);
	my $target = (eval { $service->name } // '') || '<deploying-vault-target>';
	# Printed as lines of at most 78 columns, joined with a continuation, so
	# the paste survives a terminal. The names and the path are set once on
	# their own lines, and the loop reads them back, so it is the same copy
	# as one long command and it names no value.
	my $copy = join "\n",
		"      src=$env_name dst=$target",
		"      base=$dest",
		'      for k in $(safe -T "$src" get --keys secret/vault/seal/keys); do',
		q{        safe -T "$src" get "secret/vault/seal/keys:$k" | tr -d '\n' | \\},
		'          safe -T "$dst" set "${base}vault/seal/keys" "$k@-"',
		'      done';
	my $point = [ 'Point it at a node of this cluster with %s, and deploy again for the copy command.',
		"genesis $env_name do target" ];

	my $source = $self->_in_cluster_copy;
	my @next;
	if ($source->{status} eq 'present') {
		@next = (
			[ 'Copy the shares that kit 1.2 and earlier kept in the cluster to the deploying vault:%s', "\n\n$copy\n" ],
			[ 'Then deploy again, and the kit checks the copy against the cluster\'s threshold and its own copy.' ],
		);
	} elsif ($source->{status} eq 'absent') {
		@next = (
			[ 'The cluster holds no copy at secret/vault/seal/keys, so there is nothing to copy. Write each '.
			  'share that init printed to the deploying vault as key1 through keyN, entering each one at safe\'s '.
			  'hidden prompt, starting with:%s', "\n\n      safe -T $target set ${dest}vault/seal/keys key1\n" ],
			[ 'Then deploy again.' ],
		);
	} elsif ($source->{status} eq 'unreadable') {
		@next = (
			[ 'The safe target %s reaches this cluster, but the kit could not read secret/vault/seal/keys through it, '.
			  'because %s. Authenticate with %s, and deploy again for the copy command.',
			  $env_name, $source->{failed} eq 'denied' ? 'the read was denied' : 'the read did not finish',
			  "genesis $env_name do target" ],
		);
	} elsif (!$unsealed) {
		@next = (
			[ 'Unseal this cluster first, so its own copy can be read:%s', "\n\n      genesis $env_name do unseal\n" ],
			[ 'Then deploy again, and the kit checks the safe target %s and gives the copy command.', $env_name ],
		);
	} elsif ($source->{status} eq 'elsewhere') {
		@next = (
			[ 'The safe target %s does not reach this cluster, because it reports another cluster_id, so a copy '.
			  'through it would copy another vault\'s keys.', $env_name ],
			$point,
		);
	} else {
		@next = (
			[ 'The kit could not check that the safe target %s reaches this cluster, so it gives no copy command '.
			  'that reads through it.', $env_name ],
			$point,
		);
	}

	return $self->_refuse($why,
		$found // [ 'This kit never takes unseal keys from inside the cluster they unseal, so a deploy '.
		  'now would leave it with no usable copy. It looked for the keys at %s and for a handoff '.
		  'record at %s in the deploying vault.', $dest . 'vault/seal/keys', $dest . 'vault/seal/handoff' ],
		@next,
	);
}
# }}}

# _in_cluster_copy - what the cluster itself holds at secret/vault/seal/keys {{{
# Kit 1.2 and earlier kept the shares there. This reads them only through
# the safe target named after the environment, and only after that target
# reports the same cluster_id as a node, so it never reads another vault.
# Returns { status => ... } with one of these statuses:
#   present     the copy is there, with digests => its share_digests
#   absent      the target reaches this cluster, and nothing is stored there
#   unreadable  the read did not finish, with failed => 'denied' or 'failed'
#   elsewhere   the target reports another cluster_id
#   unverified  there is no target, or no cluster_id to compare
# Only digests are kept, in memory, and nothing here prints a value or one.
sub _in_cluster_copy {
	my ($self) = @_;
	return $self->{in_cluster_copy} if $self->{in_cluster_copy};
	my $name = $self->env->name;
	my ($target) = Service::Vault->can('find_by_target') ? eval { Service::Vault->find_by_target($name) } : ();
	my $result = $self->{in_cluster_copy} = { status => 'unverified' };
	return $result unless $target;

	my $target_id = Genesis::Hook::_seal_custody::Openbao::_cluster_id(
		$self->_health(Genesis::Hook::_seal_custody::Openbao::url_base(scalar(eval { $target->url })))
	);
	my ($node_id) = grep { defined }
		map { Genesis::Hook::_seal_custody::Openbao::_cluster_id($self->_health(Genesis::Hook::_seal_custody::Openbao::node_url($_))) }
		$self->_node_ips;
	return $result unless defined($target_id) && defined($node_id);
	return $self->{in_cluster_copy} = { status => 'elsewhere' } unless $target_id eq $node_id;

	my ($data, $failed) = $self->_read_secret($target, 'secret/vault/seal/keys');
	return $self->{in_cluster_copy} = { status => 'unreadable', failed => $failed } if $failed;
	my $digests = Genesis::Hook::_seal_custody::Openbao::share_digests($data);
	undef $data;
	return $self->{in_cluster_copy} = %$digests
		? { status => 'present', digests => $digests }
		: { status => 'absent' };
}
# }}}

# _overridden - whether the operator chose to deploy without a usable copy {{{
sub _overridden {
	return (($ENV{OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY} // '') =~ /\A(?:1|y|yes|true)\z/i) ? 1 : 0;
}
# }}}

# _true - a sys/health boolean {{{
sub _true {
	my ($v) = @_;
	return 0 unless defined $v;
	return 0 if !ref($v) && ($v eq 'false' || $v eq '0' || $v eq '');
	return $v ? 1 : 0;
}
# }}}

# _deploying_vault_is_cluster - 1, 0, or undef, as SealCustody decides {{{
sub _deploying_vault_is_cluster {
	my ($self, $service) = @_;
	return Genesis::Hook::_seal_custody::Openbao::deploying_vault_is_cluster(
		$self->env, scalar(eval { $service->url }),
		nodes       => [ $self->_node_ips ],
		vault_nodes => [ $service->can('nodes') ? eval { $service->nodes } : () ],
		health      => sub { $self->_health(@_) },
	);
}
# }}}

# _threshold - the cluster's unseal threshold, from sys/seal-status {{{
# sys/seal-status answers without a token. Returns the first threshold an
# initialized node reports, or undef when none does.
sub _threshold {
	my ($self, @ips) = @_;
	for my $ip (@ips) {
		my $status = $self->_get_json(Genesis::Hook::_seal_custody::Openbao::node_url($ip) . '/v1/sys/seal-status');
		next unless ref($status) eq 'HASH' && _true($status->{initialized});
		my $t = $status->{t};
		return 0 + $t if defined($t) && !ref($t) && $t =~ /\A[0-9]+\z/ && $t >= 1;
	}
	return undef;
}
# }}}

# _deployed_before - whether this environment has a deploy behind it {{{
# Returns 1 when exodus data marks a deploy that finished, 0 when there is
# no exodus data, and undef when the kit could not read it.
#
# Genesis 3.2.0's exodus_lookup checks has() first, and has() answers false
# for a check that failed, so there a denied or unreachable vault reads as
# no exodus data.  The strict exodus_lookup came with read_flattened_secret,
# so where the environment's vault lacks that method, the kit checks the
# record itself with SealCustody::secret_exists.
sub _deployed_before {
	my ($self) = @_;
	my $env   = $self->env;
	my $vault = $env->can('vault') ? eval { $env->vault } : undef;
	if (ref($vault) && !$vault->can('read_flattened_secret')) {
		my $path = eval { $env->exodus_mount . $env->exodus_slug };
		return undef unless defined $path;
		my ($exists) = Genesis::Hook::_seal_custody::Openbao::secret_exists($vault, $path);
		return $exists;
	}
	return undef unless $env->can('exodus_lookup');
	my $exodus = eval { $env->exodus_lookup('.', {}) };
	return undef if $@;
	return ref($exodus) eq 'HASH' ? (%$exodus ? 1 : 0) : (defined($exodus) && length($exodus) ? 1 : 0);
}
# }}}

# _genesis_unseals - whether Genesis core unseals this cluster after the deploy {{{
sub _genesis_unseals {
	my ($self, $service) = @_;
	return Genesis::Hook::_seal_custody::Openbao::genesis_unseals_after_deploy(
		$self->env, scalar(eval { $service->url }),
		nodes       => [ $self->_node_ips ],
		vault_nodes => [ $service->can('nodes') ? eval { $service->nodes } : () ],
	);
}
# }}}

# _genesis_unseals_every_node - whether the running Genesis unseals every node {{{
# Older Genesis builds, such as the 3.2.0 release candidate tags, unseal
# their own secrets vault with one safe unseal, which reaches only the
# node it targets unless safe finds Strongbox.  The 3.2.0 build on our
# bastions, 26377daa54, already has commit 3881533f, which added
# Genesis::Env::_unseal_secrets_vault_cluster. That method unseals every
# node and waits for a leader, so its presence is the test.
sub _genesis_unseals_every_node {
	return 0 unless eval { require Genesis::Env; 1 };
	return Genesis::Env->can('_unseal_secrets_vault_cluster') ? 1 : 0;
}
# }}}

# _node_ips - the static IPs of this cluster's nodes, from the manifest {{{
sub _node_ips {
	my ($self) = @_;
	return Genesis::Hook::_seal_custody::Openbao::static_ips(
		scalar(eval { $self->env->manifest_lookup('instance_groups', []) })
	);
}
# }}}

# _health - the unauthenticated sys/health answer at a base URL, or undef {{{
# Answers are kept for the run, so each address is asked once.
sub _health {
	my ($self, $base) = @_;
	return undef unless defined $base;
	return $self->_get_json("$base/v1/sys/health");
}

# _get_json - an unauthenticated GET that answers a JSON map, or undef {{{
sub _get_json {
	my ($self, $url) = @_;
	return $self->{answers}{$url} if exists $self->{answers}{$url};
	my @curl = ('curl', '-sk');
	push @curl, split(' ', $ENV{CURLOPTS}) if $ENV{CURLOPTS};
	push @curl, ('-m', $ENV{TIMEOUT} // 3, $url);
	my ($out, $rc) = run({ stderr => 0 }, @curl);
	my $answer = ($rc // 1) == 0 && $out ? eval { JSON::PP::decode_json($out) } : undef;
	return $self->{answers}{$url} = ref($answer) eq 'HASH' ? $answer : undef;
}
# }}}
# }}}

1;
# vim: set ts=2 sw=2 sts=2 noet fdm=marker foldlevel=1:
