package Genesis::Hook::Addon::Openbao::Unseal v1.2.0;

use v5.20;
use warnings; # Genesis min perl version is 5.20

# Only needed for development
BEGIN {push @INC, $ENV{GENESIS_LIB} ? $ENV{GENESIS_LIB} : $ENV{HOME}.'/.genesis/lib'}

use Genesis qw/bail info run read_json_from/;
use Genesis::UI qw/prompt_for_password/;

use parent qw(Genesis::Hook::Addon);
use JSON::PP;
use POSIX ();
use File::Basename qw(dirname);
require(dirname(__FILE__) . '/_seal_custody.pm');

sub init {
	my $class = shift;
	my $obj = $class->SUPER::init(@_);
	$obj->check_minimum_genesis_version('3.2.0');
	return $obj;
}

sub cmd_details {
	return
	"Unseal every node of the OpenBAO cluster, making it available for use.\n".
	"Each Raft HA node keeps its own sealed barrier, so every node discovered\n".
	"via BOSH is checked and unsealed independently.\n".
	"Seal keys are taken, in order, from the caller (post-deploy hands over\n".
	"the keys it read before the deploy) and from the backup copy in the\n".
	"deploying vault. The kit never takes a key from inside OpenBAO itself.\n".
	"If neither source has them, you will need to provide the unseal keys\n".
	"when prompted. With seal holders, each holder decrypts their own share\n".
	"and enters it at the prompt.\n";
}

sub perform {
	my ($self) = @_;
	my $env = $self->env;

	info("");

	my $nodes = $self->_discover_nodes;

	unless ($nodes && @$nodes) {
		info("#Y{!} Could not enumerate OpenBAO nodes via BOSH - falling back to unsealing the single env target.");
		return $self->_unseal_single_target;
	}

	info("Found " . scalar(@$nodes) . " OpenBAO node(s) via BOSH.");
	info("");

	my $keys = $self->_resolve_seal_keys($nodes);

	# A follower of a new cluster is not initialized until the leader is
	# unsealed and its retry_join reaches it, and it takes no key until
	# then. Nodes that are ready go first, and the rest wait to join.
	my (@results, @joining);
	for my $node (@$nodes) {
		if ($self->_not_joined($node->{ip})) {
			push @joining, $node;
			next;
		}
		push @results, $self->_unseal_node($node, $keys);
	}
	push @results, $self->_unseal_joining(\@joining, $keys, scalar(grep { $_->{unsealed} } @results))
		if @joining;
	@results = sort { $a->{index} <=> $b->{index} } @results;

	# How many nodes answered at all, so that post-deploy can tell keys
	# that no node took from keys that every node turned down.
	$self->{key_outcome}{answered} = scalar(grep { $_->{message} ne 'unreachable' } @results)
		if ref($self->{key_outcome}) eq 'HASH' && $self->{key_outcome}{source};

	my @sealed = grep { !$_->{unsealed} } @results;

	info("");
	info("Unseal summary:");
	info("  " . ($_->{unsealed} ? '#G{+}' : $_->{kept} ? '#Y{!}' : '#R{x}') . " node $_->{index} $_->{short_ip}: $_->{message}")
		for @results;

	# With standby reads forwarded, nothing authenticated works until the
	# unsealed nodes elect a leader, so wait for one whenever a quorum is open.
	my $open = scalar(@results) - scalar(@sealed);
	$self->_wait_for_active_node($nodes) if $open * 2 > scalar(@results);

	info("");
	if (!@sealed) {
		info("#G{+ All OpenBAO nodes are unsealed}");
		$self->_ensure_secret_mount([ map { $_->{ip} } @$nodes ]);
		return $self->done(1);
	}

	info("#R{x " . scalar(@sealed) . " of " . scalar(@results) . " node(s) remain sealed}");
	return $self->done(0);
}

# _discover_nodes - enumerate OpenBAO instances via BOSH {{{
# Returns an arrayref of {index, ip} hashrefs (index is 0-based, in BOSH's
# reported instance order), or undef if enumeration is not possible (no BOSH
# access, malformed output, or no instances found) so callers can fall back
# gracefully.
sub _discover_nodes {
	my ($self) = @_;

	my ($vms, $rc) = eval { read_json_from($self->env->bosh->execute('vms', '--json')) };
	return undef if $@ || $rc || !$vms;

	my @rows = eval { @{ $vms->{Tables}[0]{Rows} } };
	return undef unless @rows;

	my @nodes;
	for my $row (@rows) {
		my $ip = ref($row->{ips}) eq 'ARRAY' ? $row->{ips}[0] : $row->{ips};
		next unless $ip;
		push @nodes, { index => scalar(@nodes), ip => $ip };
	}

	return @nodes ? \@nodes : undef;
}
# }}}

# _unseal_node - check and, if needed, unseal a single node {{{
# Returns a summary hashref: {index, ip, short_ip, unsealed, message}. Never
# prints or returns an unseal key value - only node identity, seal booleans,
# and progress/outcome text are surfaced.
sub _unseal_node {
	my ($self, $node, $keys) = @_;
	my $env   = $self->env;
	my $index = $node->{index};
	my $ip    = $node->{ip};
	my $short = _short_ip($ip);

	my $sealed = $self->_node_sealed($ip);

	unless (defined $sealed) {
		info("  #R{x} node $index ($short): unreachable");
		return { index => $index, ip => $ip, short_ip => $short, unsealed => 0, message => 'unreachable' };
	}

	unless ($sealed) {
		info("  #G{+} node $index ($short): already unsealed");
		return { index => $index, ip => $ip, short_ip => $short, unsealed => 1, message => 'already unsealed' };
	}

	info("  node $index ($short): sealed, attempting unseal...");

	if ($keys && @$keys) {
		if ($self->_submit_keys_to_node($ip, $keys)) {
			info("  #G{+} node $index ($short): unsealed");
			return { index => $index, ip => $ip, short_ip => $short, unsealed => 1, message => 'unsealed' };
		}
		info("  #Y{!} node $index ($short): automatic unseal failed, falling back to manual entry");
	}

	unless ($self->_may_prompt) {
		info("  #R{x} node $index ($short): no working seal keys, and prompting is disabled");
		return { index => $index, ip => $ip, short_ip => $short, unsealed => 0, message => 'sealed, no keys and no prompting' };
	}

	if ($self->_manual_unseal_node($env, $ip)) {
		info("  #G{+} node $index ($short): unsealed (manual)");
		return { index => $index, ip => $ip, short_ip => $short, unsealed => 1, message => 'unsealed manually' };
	}

	if (my $more = delete $self->{kept_round}{$ip}) {
		my $message = sprintf('still sealed, %d more %s it', $more, $more == 1 ? 'key opens' : 'keys open');
		info("  #Y{!} node $index ($short): $message");
		return { index => $index, ip => $ip, short_ip => $short, unsealed => 0, kept => 1, message => $message };
	}

	info("  #R{x} node $index ($short): failed to unseal");
	return { index => $index, ip => $ip, short_ip => $short, unsealed => 0, message => 'failed to unseal' };
}
# }}}

# _not_joined - whether a sealed node has yet to join the cluster {{{
# A Raft follower answers seal-status with initialized false until it has
# joined. A node that does not say, or cannot be reached, is not held back.
sub _not_joined {
	my ($self, $ip) = @_;
	my $status = $self->_seal_status($ip);
	return 0 unless ref($status) eq 'HASH' && $status->{sealed};
	return exists($status->{initialized}) && !$status->{initialized} ? 1 : 0;
}
# }}}

# _unseal_joining - unseal each follower once it joins the cluster {{{
# Takes the nodes that had not joined, the keys, and how many nodes are
# unsealed. A follower can join only an unsealed node, so with none open
# the addon does not wait. Otherwise it polls every 3 seconds, for up to
# OPENBAO_JOIN_WAIT seconds (default 90) across all of them, and unseals
# each node as soon as it reports initialized. Returns a summary for each.
sub _unseal_joining {
	my ($self, $nodes, $keys, $open) = @_;
	my $result = sub {
		my ($node, $message) = @_;
		my $short = _short_ip($node->{ip});
		info("  #R{x} node $node->{index} ($short): $message");
		return { index => $node->{index}, ip => $node->{ip}, short_ip => $short, unsealed => 0, message => $message };
	};
	return map { $result->($_, 'not initialized, and no node is unsealed for it to join') } @$nodes
		unless $open;

	my $limit    = $ENV{OPENBAO_JOIN_WAIT} // 90;
	my $interval = 3;
	my $waited   = 0;
	info("  waiting up to $limit seconds for " . scalar(@$nodes) . " node(s) to join the cluster...");

	my @pending = @$nodes;
	my @done;
	while (1) {
		my @still;
		for my $node (@pending) {
			if ($self->_not_joined($node->{ip})) {
				push @still, $node;
				next;
			}
			push @done, $self->_unseal_node($node, $keys);
		}
		@pending = @still;
		last if !@pending || $waited >= $limit;
		my $step = $limit - $waited < $interval ? $limit - $waited : $interval;
		$self->_pause($step);
		$waited += $step;
	}
	return (@done, map { $result->($_, "has not joined the cluster after $limit seconds") } @pending);
}
# }}}

# _may_prompt - whether this run may ask the operator for keys {{{
# post-deploy passes allow_prompts, which is false under -y or without a
# terminal, so a deploy never blocks on a prompt. A direct
# `genesis do <env> -- unseal` leaves it unset and may prompt.
sub _may_prompt {
	my ($self) = @_;
	return exists($self->{allow_prompts}) ? ($self->{allow_prompts} ? 1 : 0) : 1;
}
# }}}

# _node_sealed - query a single node's own seal status {{{
# sys/seal-status is unauthenticated, so this hits the node directly and
# never needs (or sends) any secret material. Returns 1 (sealed), 0
# (unsealed), or undef (unreachable / unparsable response).
sub _node_sealed {
	my ($self, $ip) = @_;

	my $curl_opts = $ENV{CURLOPTS} // '';
	my $timeout   = $ENV{TIMEOUT}  // 5;

	my ($out, $rc) = run({ stderr => 0 },
		"curl -Lsk $curl_opts -m$timeout " . Genesis::Hook::_seal_custody::Openbao::node_url($ip) . "/v1/sys/seal-status"
	);
	return undef unless $rc == 0 && $out;

	my $status = eval { JSON::PP::decode_json($out) };
	return undef unless ref($status) eq 'HASH' && exists $status->{sealed};

	return $status->{sealed} ? 1 : 0;
}
# }}}

# _submit_keys_to_node - unseal a single node directly via its own API {{{
# Submits stored keys one at a time to this node's sys/unseal endpoint until
# it reports unsealed or the key list is exhausted. A key that completes the
# threshold on a node joining Raft does not unseal it at once: the node
# answers sealed with its progress back at 0 and unseals on its own seconds
# later. Another key would start a new round, so the addon stops there and
# waits for the node, within OPENBAO_UNSEAL_WAIT. These are keys the kit
# supplies itself, stored, handed over by pre-deploy, or collected in full
# by init, so they start a round of their own, and keys that leave the node
# sealed take their partial round with them, as _reset_unseal_round
# describes. When that reset does not go through, the round's nonce, or ''
# when no answer named one, is kept in kit_round for the node, so the
# prompt can try once more and say whose keys the round holds. Returns 1/0.
sub _submit_keys_to_node {
	my ($self, $ip, $keys) = @_;
	return 0 unless $keys && @$keys;

	$self->_reset_unseal_round($ip);
	my $nonce;
	for my $key (@$keys) {
		my $status = $self->_unseal_request($ip, $key);
		next unless $status;
		return 1 unless $status->{sealed};
		return $self->_await_unsealed($ip) if _round_completed($status);
		$nonce = $status->{nonce} if defined($status->{nonce}) && length($status->{nonce});
	}

	my $final = $self->_node_sealed($ip);
	return 1 if defined($final) && !$final;
	my $cleared = defined($nonce) ? $self->_reset_unseal_round($ip, $nonce) : 0;
	$self->{kit_round}{$ip} = $nonce // '' unless $cleared;
	return 0;
}
# }}}

# _reset_unseal_round - discard a node's partial unseal round {{{
# A node keeps the keys of an unfinished round until a key completes the
# threshold, and then it forgets the round whether or not the keys opened
# it. A round that holds a stale key therefore fails as a whole, and keys
# submitted on top of a leftover round can fail although enough of them are
# good. Before a set of keys the kit supplies, and after such a set leaves
# the node sealed, the addon reads the node's seal-status and asks
# sys/unseal for a reset only when the node is sealed and holds a partial
# round. Keys a person types are never reset around. An unsealed node,
# and a node finishing a round that a key completed, report no progress and
# are left alone. After a set, the reset needs the nonce of the round the
# keys went into, and the round is discarded only while it is still that
# round, so a round started since then is kept. When no answer named a
# round, no reset follows the set, and the reset before the kit's next set
# of keys clears any round these keys left. The server's reset takes no
# nonce, so a key that lands between the status read and the reset is
# discarded with the round, and two runs at once against one node can undo
# each other's round. A
# reset that fails or is refused is reported and never stops the unseal.
# The body carries no key. Returns 1 when a round was discarded.
sub _reset_unseal_round {
	my ($self, $ip, $nonce) = @_;
	my $status = $self->_seal_status($ip);
	my $progress = ref($status) eq 'HASH' ? _whole($status->{progress}) : undef;
	return 0 unless $progress && $status->{sealed};
	return 0 if defined($nonce) && ($status->{nonce} // '') ne $nonce;

	my $curl_opts = $ENV{CURLOPTS} // '';
	my $timeout   = $ENV{TIMEOUT}  // 5;
	my @curl_args = ('curl', '-Lsk');
	push @curl_args, split(' ', $curl_opts) if $curl_opts;
	push @curl_args, ('-m', $timeout, '-X', 'PUT', '--data-binary', '@-', Genesis::Hook::_seal_custody::Openbao::node_url($ip) . '/v1/sys/unseal');

	my ($out, $rc) = run({ stdin => JSON::PP::encode_json({ reset => JSON::PP::true }), stderr => 0 }, @curl_args);
	my $answer = $rc == 0 && $out ? eval { JSON::PP::decode_json($out) } : undef;
	if (ref($answer) eq 'HASH' && $answer->{sealed} && (_whole($answer->{progress}) // 1) == 0) {
		my $threshold = _whole($status->{t});
		info("  #Y{!} discarded a partial unseal round that held %d%s keys on the node at %s",
			$progress, defined($threshold) ? " of $threshold" : '', $ip);
		return 1;
	}
	info("  #Y{!} could not discard the partial unseal round on the node at %s, so the keys may not open it", $ip);
	return 0;
}
# }}}

# _round_completed - whether an unseal answer says a key finished a round {{{
# A node answers each key it takes with its progress toward the threshold,
# so an answer that is still sealed with the progress back at 0 means the
# key completed the threshold and the node is unsealing on its own, as a
# node joining Raft does. An answer without a progress that is a whole
# number says nothing.
sub _round_completed {
	my ($status) = @_;
	return 0 unless ref($status) eq 'HASH' && $status->{sealed};
	my $progress = _whole($status->{progress});
	return defined($progress) && $progress == 0 ? 1 : 0;
}
# }}}

# _whole - a seal-status count as a number, or undef {{{
# OpenBAO sends progress and t as whole numbers. Anything else, digits
# outside ASCII included, counts as unknown, so it is never compared,
# printed, or warned about.
sub _whole {
	my ($value) = @_;
	return defined($value) && !ref($value) && $value =~ /\A[0-9]+\z/ ? $value + 0 : undef;
}
# }}}

# _await_unsealed - wait for a node that is finishing its unseal {{{
# Polls the node's seal status every 3 seconds, for up to
# OPENBAO_UNSEAL_WAIT seconds (default 30). Returns 1 once it is unsealed.
sub _await_unsealed {
	my ($self, $ip) = @_;
	my $limit    = $ENV{OPENBAO_UNSEAL_WAIT} // 30;
	my $interval = 3;
	my $waited   = 0;
	while (1) {
		my $sealed = $self->_node_sealed($ip);
		return 1 if defined($sealed) && !$sealed;
		last if $waited >= $limit;
		my $step = $limit - $waited < $interval ? $limit - $waited : $interval;
		$self->_pause($step);
		$waited += $step;
	}
	info("  #Y{!} the node at $ip took its keys but was still sealed after $limit seconds");
	return 0;
}
# }}}

# _submit_unseal_key - PUT a single unseal key to one node {{{
# Returns the node's resulting sealed state (1/0), or undef if the request
# failed. See _unseal_request.
sub _submit_unseal_key {
	my ($self, $ip, $key) = @_;
	my $status = $self->_unseal_request($ip, $key);
	return undef unless $status;
	return $status->{sealed} ? 1 : 0;
}
# }}}

# _unseal_request - PUT a single unseal key to one node, and return its answer {{{
# SECURITY: the key value is written to curl's STDIN as a JSON body
# (`--data-binary @-`) and never appears as a CLI argument, so it cannot show
# up in argv, process listings, or Genesis's command trace log, and it is
# never written to disk. Returns the node's answer, which holds its seal
# state and progress and no key, or undef if the request failed.
sub _unseal_request {
	my ($self, $ip, $key) = @_;

	my $curl_opts = $ENV{CURLOPTS} // '';
	my $timeout   = $ENV{TIMEOUT}  // 5;
	my $body      = JSON::PP::encode_json({ key => $key });

	my @curl_args = ('curl', '-Lsk');
	push @curl_args, split(' ', $curl_opts) if $curl_opts;
	push @curl_args, ('-m', $timeout, '-X', 'PUT', '--data-binary', '@-', Genesis::Hook::_seal_custody::Openbao::node_url($ip) . '/v1/sys/unseal');

	my ($out, $rc) = run({ stdin => $body, stderr => 0 }, @curl_args);
	return undef unless $rc == 0 && $out;

	my $status = eval { JSON::PP::decode_json($out) };
	return undef unless ref($status) eq 'HASH' && exists $status->{sealed};

	return $status;
}
# }}}

# _manual_unseal_node - prompt for keys and unseal one node interactively {{{
# Reads each key with terminal echo off and submits it straight to the node's
# own sys/unseal endpoint. It never touches the env's safe target, because
# repointing that alias at a sealed peer breaks every later safe call and
# strands the operator without auth. A key that completes the threshold on a
# node joining Raft ends the prompts, and the addon waits for the node as
# _submit_keys_to_node does. The kit never resets a round around keys a
# person types. When the node already holds a partial round, the prompt
# says how far it is and the typed keys continue it, and a typed round that
# falls short is kept, so holders who each run the addon with one share add
# up. The one reset here is around the kit's own keys. When this run's
# stored or handed-over keys left a round that could not be discarded, it
# is tried once more, matched to that round's nonce, and if the round is
# still there the prompt says it holds keys this run sent. The prompt asks
# for the keys a typed round still needs, and for the whole threshold when
# there is no round, its progress is unknown, or it holds the kit's own
# keys, which may fail it when it fills. A typed key that fills a round
# the node then discards is not blamed, and the prompt says every holder
# must enter a share again. When the operator stops short of a typed
# round's threshold, with every key accepted, the round is kept on purpose,
# and kept_round tells _unseal_node how many more keys open the node, so
# the summary does not call it a failure. Returns 1 when the node ends up
# unsealed.
sub _manual_unseal_node {
	my ($self, $env, $ip) = @_;
	my $status = $self->_seal_status($ip);
	unless ($status) {
		info("  #R{x} Could not read seal status from $ip for manual unseal");
		return 0;
	}
	my $kit_round = delete $self->{kit_round}{$ip};
	$status = $self->_seal_status($ip) // $status
		if defined($kit_round) && length($kit_round) && $self->_reset_unseal_round($ip, $kit_round);
	my $threshold = _whole($status->{t}) || 3;
	my $held      = _whole($status->{progress});
	my $needed    = $threshold;
	my $kit_held  = 0;
	if ($status->{sealed} && $held) {
		my $after = "Keys typed here add to that round, so if one of those keys is stale the round fails when it fills, and a full threshold is needed after that.";
		if (defined($kit_round) && length($kit_round) && ($status->{nonce} // '') eq $kit_round) {
			info("  #Y{!} The node at %s holds %d of %d keys this run sent, which did not open it and which the kit could not discard. %s", $ip, $held, $threshold, $after);
			$kit_held = 1;
		} elsif (defined($kit_round) && !length($kit_round)) {
			info("  #Y{!} The node at %s holds %d of %d keys, and the round may hold keys this run sent, which did not open it. %s", $ip, $held, $threshold, $after);
			$kit_held = 1;
		} else {
			info("  The node at %s holds %d of %d keys from an earlier entry, and the keys typed here add to them.", $ip, $held, $threshold);
			$needed = $threshold - $held . ' more' if $held < $threshold;
		}
	}
	info("  Enter the unseal keys for the node at %s (%s needed, input is hidden):", $ip, $needed);
	my ($attempts, $stopped, $refused) = (0, 0, 0);
	my $progress = $status->{sealed} ? $held // 0 : 0;
	while ($attempts < $threshold + 2) {
		my $key = prompt_for_password("  Key: ");
		if (!defined($key) || $key eq '') {
			$stopped = 1;
			last;
		}
		$attempts++;
		my $answer = $self->_unseal_request($ip, $key);
		if (!$answer) {
			$refused++;
			# A key that fills the round makes the node combine it, and a
			# round that fails is gone, whichever of its keys was wrong.
			my $now = $progress && $progress == $threshold - 1 ? $self->_seal_status($ip) : undef;
			if (ref($now) eq 'HASH' && $now->{sealed} && (_whole($now->{progress}) // 1) == 0) {
				info("  #Y{!} That key filled the round on the node at %s, and the keys in it did not open the node, so the node discarded the round. "
					. "One of the keys in it was wrong, so every holder must enter a share again.", $ip);
				$progress = 0;
				next;
			}
			info("  #Y{!} node at $ip rejected that key or did not answer");
			next;
		}
		return 1 unless $answer->{sealed};
		return $self->_await_unsealed($ip) if _round_completed($answer);
		$progress = _whole($answer->{progress}) // $progress;
	}
	my $final = $self->_seal_status($ip);
	return 0 unless ref($final) eq 'HASH' && exists $final->{sealed};
	return 1 unless $final->{sealed};
	my $kept = _whole($final->{progress});
	return 0 unless $kept && $kept < $threshold;
	info("  The node at %s keeps %d of %d keys, so %d more open it.", $ip, $kept, $threshold, $threshold - $kept);
	# The operator stopped short on purpose, so the round is kept and not a
	# failure, unless a key was refused or the round holds the kit's keys.
	$self->{kept_round}{$ip} = $threshold - $kept if $stopped && !$refused && !$kit_held;
	return 0;
}
# }}}

# _seal_status - fetch a node's full seal-status document {{{
sub _seal_status {
	my ($self, $ip) = @_;
	my $curl_opts = $ENV{CURLOPTS} // '';
	my $timeout   = $ENV{TIMEOUT}  // 5;
	my ($out, $rc) = run({ stderr => 0 },
		"curl -Lsk $curl_opts -m$timeout " . Genesis::Hook::_seal_custody::Openbao::node_url($ip) . "/v1/sys/seal-status"
	);
	return undef unless $rc == 0 && $out;
	my $status = eval { JSON::PP::decode_json($out) };
	return ref($status) eq 'HASH' ? $status : undef;
}
# }}}

# _ensure_secret_mount - finish a holder-mode init once the cluster is open {{{
# A holder-mode init leaves the cluster sealed, so the secret KV v2 mount and
# the handshake that `safe init` makes do not exist until the first unseal.
# The deploying vault's handoff record marks such a cluster, and a record of
# its own at vault/seal/secret-mount marks the job done, so the handoff
# record is never rewritten. That record names the cluster_id it was made
# for, so a cluster recreated since then, which has a new cluster_id and no
# mount, gets its mount again. The mount is made through the safe target
# named after the environment, so this first checks that the target reaches
# this cluster, by comparing its sys/health cluster_id with a node's. Takes
# the node addresses. Returns 1 when the mount exists.
sub _ensure_secret_mount {
	my ($self, $ips) = @_;
	my $name  = $self->env->name;
	my $vault = eval { $self->vault } or return 0;
	my $base  = eval { $self->env->secrets_base() } or return 0;

	return 0 unless eval { $vault->has($base . 'vault/seal/handoff') };

	my ($node_id) = grep { defined } map { _cluster_id($self->_node_health($_)) } @{ $ips // [] };
	my $record = eval {
		$vault->can('read_flattened_secret')
			? $vault->read_flattened_secret($base . 'vault/seal/secret-mount')
			: $vault->get($base . 'vault/seal/secret-mount')
	};
	return 1 if defined($node_id) && ref($record) eq 'HASH'
		&& defined($record->{cluster_id}) && $record->{cluster_id} eq $node_id;

	my $make = "safe -T $name vault secrets enable -path=secret kv-v2";
	my ($target) = Service::Vault->can('find_by_target') ? eval { Service::Vault->find_by_target($name) } : ();
	my $target_base = Genesis::Hook::_seal_custody::Openbao::url_base(scalar(eval { $target->url }));
	my $target_id   = defined($target_base) ? _cluster_id($self->_health_at($target_base)) : undef;
	unless (defined($target_id) && defined($node_id) && $target_id eq $node_id) {
		info("#Y{!} The safe target #C{%s} does not reach this cluster, or could not be checked, so its #C{secret} mount was left alone.", $name);
		info("  Point it at a node with #G{genesis %s do target}, then run #G{genesis %s do unseal} again, or create the mount with #G{%s}.", $name, $name, $make);
		return 0;
	}

	my ($out, $rc) = run({ stderr => 0 }, 'safe', '-T', $name, 'vault', 'secrets', 'list', '-format=json');
	my $mounts = $rc == 0 ? eval { JSON::PP::decode_json($out) } : undef;
	unless (ref($mounts) eq 'HASH') {
		info("#Y{!} Could not list the OpenBAO mounts, so the #C{secret} mount was not checked.");
		info("  Authenticate with #G{genesis %s do target}, then run #G{genesis %s do unseal} again.", $name, $name);
		return 0;
	}

	unless (exists $mounts->{'secret/'}) {
		info("Creating the #C{secret} KV v2 mount, which a holder-mode init leaves for the first unseal...");
		my (undef, $enable_rc) = run({ stderr => 0 }, 'safe', '-T', $name, 'vault', 'secrets', 'enable', '-path=secret', 'kv-v2');
		unless ($enable_rc == 0) {
			info("#R{x} Could not create the #C{secret} mount. Create it with #G{%s}.", $make);
			return 0;
		}
		my (undef, $knock_rc) = run({ stderr => 0 }, 'safe', '-T', $name, 'set', 'secret/handshake', 'knock=knock');
		info("#Y{!} Could not write #C{secret/handshake}.") unless $knock_rc == 0;
		info("  #G{+} Created the #C{secret} mount");
	}

	eval {
		$vault->set_path($base . 'vault/seal/secret-mount', {
			mounted_at => POSIX::strftime('%Y-%m-%dT%H:%M:%SZ', gmtime),
			mounted_by => 'openbao unseal',
			cluster_id => $node_id,
		});
		1;
	} or info("#Y{!} Could not record the mount as done, so the next unseal checks it again.");
	return 1;
}

sub _cluster_id {
	my ($health) = @_;
	return undef unless ref($health) eq 'HASH';
	my $id = $health->{cluster_id};
	return defined($id) && !ref($id) && length($id) ? $id : undef;
}
# }}}

# _resolve_seal_keys - pick the seal keys to unseal with {{{
# Keys handed over by the caller come first, because they were read before
# the deploy. The backup copy in the deploying vault comes next, unless that
# vault is this OpenBAO, since the kit never takes a key from inside the
# cluster it unseals. Takes the discovered nodes, when known, to tell.
# Returns an arrayref, possibly empty, and never logs a value.
#
# It also leaves key_outcome behind, so that post-deploy can say why a
# deploy that ends with every node sealed used no key. That is either
# { source => 'handed' or 'backup', count => N, path => P for a backup,
#   answered => how many nodes answered during the unseal },
# or { none => why, ... } with one of these reasons and what it names:
#   both_copies                 path, handoff, retire (the two commands)
#   handoff_unchecked           path, handoff, failed ('denied' or 'failed')
#   deploying_vault_is_cluster  the kit never reads the cluster it unseals
#   cluster_unknown             it cannot tell, so it reads nothing
#   unreadable                  path, failed
#   absent                      path, where nothing is stored
#   handoff_only                path, where nothing is stored, and handoff,
#                               a record that says holders keep the shares
#   unusable                    path, which holds no usable key
#   no_vault                    there is no deploying vault to read
sub _resolve_seal_keys {
	my ($self, $nodes) = @_;

	my $handed = $self->{seal_keys};
	if (ref($handed) eq 'ARRAY' && @$handed) {
		info("Using " . scalar(@$handed) . " seal key(s) handed over by the deploy");
		$self->{key_outcome} = { source => 'handed', count => scalar(@$handed) };
		return $handed;
	}

	return $self->_load_backup_seal_keys($nodes);
}
# }}}

# _load_backup_seal_keys - read the init addon's backup copy of the keys {{{
# The init addon writes the keys to the deploying vault under this env's
# secrets_base. That copy lives outside this cluster, so it stays readable
# while every node is sealed. Returns an arrayref of key values ordered
# key1..keyN, possibly empty, and never logs a value.
sub _load_backup_seal_keys {
	my ($self, $nodes) = @_;

	info("Checking the deploying vault for a backup copy of the seal keys...");

	my $vault = eval { $self->vault };
	my @ips = map { $_->{ip} } grep { ref($_) eq 'HASH' } @{ ref($nodes) eq 'ARRAY' ? $nodes : [] };
	if ($vault) {
		# When the kit cannot tell, it reads nothing, because the safe side for
		# a reader is never to touch what may be an in-cluster copy.
		my $is_cluster = Genesis::Hook::_seal_custody::Openbao::deploying_vault_is_cluster(
			$self->env, scalar(eval { $vault->url }),
			nodes  => \@ips,
			health => sub { $self->_health_at(@_) },
		);
		unless (defined $is_cluster) {
			info("The kit cannot tell whether the deploying vault is this OpenBAO, so it reads no seal keys from it");
			$self->{key_outcome} = { none => 'cluster_unknown' };
			return [];
		}
		if ($is_cluster) {
			info("The deploying vault is this OpenBAO, and the kit never takes seal keys from the cluster they unseal");
			$self->{key_outcome} = { none => 'deploying_vault_is_cluster' };
			return [];
		}
	}

	# read_secret keeps every share out of the Genesis logs, which the
	# vault's own get does not do on every Genesis build.
	my $path = eval { $self->env->secrets_base() . 'vault/seal/keys' };
	my ($data, $failed) = $vault && $path
		? Genesis::Hook::_seal_custody::Openbao::read_secret($vault, $path)
		: (undef, undef);

	if ($failed) {
		info("Could not read the backup seal keys from the deploying vault: %s",
			$failed eq 'denied' ? 'the vault denied the read' : 'the read did not finish');
		$self->{key_outcome} = { none => 'unreadable', path => $path, failed => $failed };
		return [];
	}
	unless (ref($data) eq 'HASH' && %$data) {
		info("No backup seal keys found in the deploying vault");
		$self->{key_outcome} = $vault && $path ? { none => 'absent', path => $path } : { none => 'no_vault' };
		# A handoff record in place of the copy says the seal holders keep
		# the shares, which the reason for a sealed end should name.
		my $handoff = $vault && $path ? eval { $self->env->secrets_base() . 'vault/seal/handoff' } : undef;
		my ($record) = defined($handoff) ? Genesis::Hook::_seal_custody::Openbao::secret_exists($vault, $handoff) : ();
		if ($record) {
			info("The handoff record at #C{%s} says the seal holders keep the shares", $handoff);
			$self->{key_outcome} = { none => 'handoff_only', path => $path, handoff => $handoff };
		}
		return [];
	}

	my $keys = Genesis::Hook::_seal_custody::Openbao::seal_key_values($data);
	return [] if @$keys && !$self->_plain_copy_is_alone($vault, $path);
	if (@$keys) {
		info("  #G{+} Found " . scalar(@$keys) . " backup seal key(s) at #C{$path}");
		$self->{key_outcome} = { source => 'backup', count => scalar(@$keys), path => $path };
	} else {
		info("No usable backup seal keys found at #C{$path}");
		$self->{key_outcome} = { none => 'unusable', path => $path };
	}
	return $keys;
}
# }}}

# _plain_copy_is_alone - whether no handoff record sits beside the plain copy {{{
# A holder-mode handoff record beside the plain copy means one of the two
# belongs to an earlier cluster, and the unseal would send that cluster's
# shares to this one. A sealed node reports no cluster_id, and its threshold
# and share count can rule a copy out but never in, so the kit cannot tell
# which copy is this cluster's and takes neither. A check that does not
# finish may hide a record, so it counts as one. Returns 1 when the plain
# copy is alone, else 0 after saying why.
sub _plain_copy_is_alone {
	my ($self, $vault, $path) = @_;
	my $handoff = eval { $self->env->secrets_base() . 'vault/seal/handoff' };
	my ($beside, $failed) = defined($handoff)
		? Genesis::Hook::_seal_custody::Openbao::secret_exists($vault, $handoff)
		: (undef, 'failed');
	return 1 if defined($beside) && !$beside;

	unless (defined $beside) {
		info("#Y{!} Found backup seal keys at #C{%s}, but could not check for a handoff record at #C{%s}, because %s.",
			$path, $handoff // 'vault/seal/handoff', $failed eq 'denied' ? 'the vault denied the read' : 'the check did not finish');
		info("A record there would mean these keys belong to an earlier cluster, so the kit uses none of them.");
		$self->{key_outcome} = { none => 'handoff_unchecked', path => $path, handoff => $handoff, failed => $failed };
		return 0;
	}
	my $target = eval { $vault->name };
	my @retire = map { Genesis::Hook::_seal_custody::Openbao::retire_command($target, $_) } ($path, $handoff);
	info("#Y{!} The deploying vault holds both backup seal keys at #C{%s} and a handoff record at #C{%s}. "
		. "One of them belongs to an earlier cluster, and the kit cannot tell which, so it uses neither.", $path, $handoff);
	info("Retire the earlier cluster's copy, keeping every version, with #G{%s} or #G{%s}.", @retire);
	$self->{key_outcome} = { none => 'both_copies', path => $path, handoff => $handoff, retire => \@retire };
	return 0;
}
# }}}

# _wait_for_active_node - poll until one node reports itself active {{{
# sys/health is unauthenticated and answers on standbys too (with a non-200
# status), so each node is asked directly. Gives up after OPENBAO_ACTIVE_WAIT
# seconds (default 90) and reports, without failing, because the unseal
# itself has already succeeded. Returns 1 once a node is active, else 0.
sub _wait_for_active_node {
	my ($self, $nodes) = @_;

	my $limit    = $ENV{OPENBAO_ACTIVE_WAIT} // 90;
	my $interval = 3;
	my $waited   = 0;

	info("");
	info("Waiting for the OpenBAO nodes to elect an active node...");
	while (1) {
		for my $node (@$nodes) {
			my $health = $self->_node_health($node->{ip});
			next unless $health && !$health->{sealed} && exists($health->{standby}) && !$health->{standby};
			info("  #G{+} node $node->{index} (" . _short_ip($node->{ip}) . ") is the active node");
			return 1;
		}
		last if $waited >= $limit;
		$self->_pause($interval);
		$waited += $interval;
	}

	info("  #Y{!} No active node after ${limit}s - authenticated calls will fail until one is elected");
	return 0;
}

sub _pause { sleep($_[1]) }
# }}}

# _node_health - fetch a single node's sys/health document {{{
sub _node_health {
	my ($self, $ip) = @_;
	return $self->_health_at(Genesis::Hook::_seal_custody::Openbao::node_url($ip));
}

# _health_at - fetch the sys/health document at a base URL {{{
sub _health_at {
	my ($self, $base) = @_;
	return undef unless defined $base;
	my $curl_opts = $ENV{CURLOPTS} // '';
	my $timeout   = $ENV{TIMEOUT}  // 5;
	my ($out, $rc) = run({ stderr => 0 },
		"curl -sk $curl_opts -m$timeout $base/v1/sys/health"
	);
	return undef unless $rc == 0 && $out;
	my $health = eval { JSON::PP::decode_json($out) };
	return ref($health) eq 'HASH' ? $health : undef;
}
# }}}
# }}}

# _unseal_single_target - legacy whole-cluster unseal, used when BOSH-based {{{
# per-node discovery is unavailable. Reaches only the env's single safe
# target, matching this addon's pre-per-node behavior.
sub _unseal_single_target {
	my ($self) = @_;
	my $env = $self->env;

	my ($status_out, $status_rc) = run({ stderr => 0 },
		'safe', '-T', $env->name, 'vault', 'status', '-format=json'
	);

	# A return inside the eval would only leave the eval, so decide there and
	# return out here.
	my $already_open = $status_rc == 0
		&& eval { !JSON::PP::decode_json($status_out)->{sealed} };
	if ($already_open) {
		info("#G{+ OpenBAO is already unsealed}");
		info("");
		run({ interactive => 1 }, 'safe', '-T', $env->name, 'status');
		return $self->done(1);
	}

	# Without BOSH, the env-name target is the only address this path knows
	# for the cluster, and it is the one this path unseals.
	my @target_hosts = grep { defined } map { Genesis::Hook::_seal_custody::Openbao::url_host(eval { $_->url }) }
		(Service::Vault->can('find_by_target') ? eval { Service::Vault->find_by_target($env->name) } : ());
	my $keys = $self->_resolve_seal_keys([ map { { ip => $_ } } @target_hosts ]);

	if (@$keys) {
		info("");
		info("Attempting automatic unseal with the seal keys we found...");

		my $keys_content = join("\n", @$keys) . "\n";
		my ($unseal_out, $unseal_rc) = run(
			{ stdin => $keys_content, stderr => 1 },
			'safe', '-T', $env->name, 'unseal'
		);

		if ($unseal_rc == 0) {
			info("#G{+ OpenBAO unsealed successfully!}");
			$self->_ensure_secret_mount(\@target_hosts);
			info("");
			run({ interactive => 1 }, 'safe', '-T', $env->name, 'status');
			return $self->done(1);
		}

		info("#R{x Automatic unseal failed}");
		info("");
		info("Falling back to manual unseal...");
	}

	unless ($self->_may_prompt) {
		info("#R{x} No seal keys available and prompting is disabled - OpenBAO stays sealed");
		return $self->done(0);
	}

	info("");
	info("Please enter the unseal keys when prompted:");

	my (undef, $manual_rc) = run({ interactive => 1 }, 'safe', '-T', $env->name, 'unseal');
	$self->_ensure_secret_mount(\@target_hosts) if ($manual_rc // 1) == 0;

	return $self->done();
}
# }}}

# _short_ip - render an IP as its last two octets, e.g. "10.0.20.5" -> ".20.5" {{{
sub _short_ip {
	my ($ip) = @_;
	return $ip unless $ip =~ /^\d+\.\d+\.(\d+\.\d+)$/;
	return ".$1";
}
# }}}

1;
# vim: set ts=2 sw=2 sts=2 noet fdm=marker foldlevel=1:
