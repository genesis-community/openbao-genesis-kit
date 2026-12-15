package Genesis::Hook::_seal_custody::Openbao v2.0.0;

# Shared rules for where this kit's unseal shares live.  The hooks load it
# with: require(dirname(__FILE__) . '/_seal_custody.pm');
#
# The kit never keeps a share inside the OpenBAO the share unseals.  Without
# holder keys, init hands the plain shares to the deploying vault at
# <secrets_base>vault/seal/keys.  With params.seal_holders, init has
# OpenBAO encrypt each share to its holder's PGP key, and only the
# ciphertexts are written, to <secrets_base>vault/seal/handoff.

use v5.20;
use warnings;
use Digest::SHA qw(sha256_hex);
use IO::Select ();
use IPC::Open3 ();
use JSON::PP ();
use MIME::Base64 qw(decode_base64);
use Scalar::Util ();
use Socket ();
use Symbol ();

our $DEFAULT_THRESHOLD = 3;
our $MIN_HOLDERS       = 3;

# seal_holder_errors - what is wrong with the holder params, if anything {{{
# Takes params.seal_holders and params.seal_threshold as looked up, either of
# which may be undef.  Returns a list of messages, empty when the params are
# usable or absent.  Holder keys are public, so a message may name a holder,
# but it never quotes a key.
sub seal_holder_errors {
	my ($holders, $threshold) = @_;

	unless (defined $holders) {
		return defined($threshold)
			? ('params.seal_threshold is set without params.seal_holders, and only holder mode uses it')
			: ();
	}
	return ('params.seal_holders must be a list of holders, each with name, fingerprint, and pgp_public_key')
		unless ref($holders) eq 'ARRAY';

	my (@errors, %first_with, %first_key);
	for my $i (0 .. $#$holders) {
		my $n      = $i + 1;
		my $holder = $holders->[$i];
		unless (ref($holder) eq 'HASH') {
			push @errors, "holder $n must be a map with name, fingerprint, and pgp_public_key";
			next;
		}

		my $label = "holder $n";
		$label .= " ($holder->{name})" if _present($holder->{name});

		for my $field (qw/name fingerprint pgp_public_key/) {
			push @errors, "$label has no $field" unless _present($holder->{$field});
		}

		if (_present($holder->{fingerprint})) {
			my $fingerprint = $holder->{fingerprint};
			if ($fingerprint !~ /\A[0-9A-Fa-f]{40}\z/) {
				push @errors, "$label has a fingerprint that is not 40 hex characters";
			} elsif (my $other = $first_with{uc $fingerprint}) {
				push @errors, "holders $other and $n share a fingerprint";
			} else {
				$first_with{uc $fingerprint} = $n;
			}
		}

		if (_present($holder->{pgp_public_key})) {
			push @errors, "$label has a pgp_public_key that is not base64 of the binary key, with no spaces or line breaks"
				if $holder->{pgp_public_key} !~ m{\A[A-Za-z0-9+/]+={0,2}\z};

			# The fingerprint is only a label the kit never checks against the
			# key, so the key itself is what tells two holders apart.
			my $identity = pgp_key_identity($holder->{pgp_public_key});
			if (my $other = $first_key{$identity}) {
				push @errors, "holders $other and $n share a pgp_public_key, so one person would hold two shares";
			} else {
				$first_key{$identity} = $n;
			}
		}
	}

	my $count = scalar(@$holders);
	push @errors, "params.seal_holders names $count holder(s), and holder mode needs at least $MIN_HOLDERS holders"
		if $count < $MIN_HOLDERS;

	my $t = defined($threshold) ? $threshold : $DEFAULT_THRESHOLD;
	my $whole = !ref($t) && $t =~ /\A[0-9]+\z/;
	push @errors, "params.seal_threshold must be a whole number between 2 and $count, the number of holders"
		unless $whole && $t >= 2 && $t <= $count;

	my $distinct = scalar(keys %first_key);
	push @errors, "params.seal_threshold of $t is more than the $distinct distinct holder keys, so no quorum of different people can unseal"
		if $whole && $t <= $count && $distinct < $count && $t > $distinct;

	return @errors;
}
# }}}

# pgp_key_identity - what makes two holder keys the same key {{{
# Takes a pgp_public_key param.  Whitespace is ignored and the base64 is
# decoded.  When the export starts with an OpenPGP public-key packet (tag 6),
# that packet's body is the identity, so one key exported twice with
# different signatures or user IDs still counts once.  Anything else is
# compared as the whole decoded export.  Returns a digest, never the key.
sub pgp_key_identity {
	my ($key) = @_;
	(my $compact = $key // '') =~ s/\s+//g;
	my $bytes = decode_base64($compact);
	my $primary = _first_packet_body($bytes, 6);
	return sha256_hex(defined($primary) ? "primary:$primary" : "export:$bytes");
}

# _first_packet_body - the body of the first packet when it has the given tag {{{
sub _first_packet_body {
	my ($bytes, $want) = @_;
	return undef unless defined($bytes) && length($bytes) >= 2;
	my @b = unpack('C*', substr($bytes, 0, 6));
	my $head = $b[0];
	return undef unless $head & 0x80;

	my ($tag, $len, $off);
	if ($head & 0x40) {    # new format
		$tag = $head & 0x3F;
		my $o1 = $b[1] // return undef;
		if ($o1 < 192)     { ($len, $off) = ($o1, 2) }
		elsif ($o1 < 224)  { return undef unless defined $b[2]; ($len, $off) = ((($o1 - 192) << 8) + $b[2] + 192, 3) }
		elsif ($o1 == 255) { return undef unless defined $b[5]; ($len, $off) = (unpack('N', substr($bytes, 2, 4)), 6) }
		else               { return undef }    # partial lengths never frame a key packet
	} else {                 # old format
		$tag = ($head >> 2) & 0x0F;
		my $type = $head & 0x03;
		if    ($type == 0) { ($len, $off) = ($b[1], 2) }
		elsif ($type == 1) { return undef unless defined $b[2]; ($len, $off) = (unpack('n', substr($bytes, 1, 2)), 3) }
		elsif ($type == 2) { return undef unless defined $b[4]; ($len, $off) = (unpack('N', substr($bytes, 1, 4)), 5) }
		else               { return undef }
	}
	return undef unless $tag == $want && $off + $len <= length($bytes);
	return substr($bytes, $off, $len);
}
# }}}
# }}}

# seal_threshold - the threshold holder mode uses {{{
# safe_path - a vault path in the form safe accepts {{{
# safe rejects a leading slash and a doubled one, but secrets_base can
# carry either, so advice that names a path for safe goes through here.
sub safe_path {
	my ($path) = @_;
	$path = '' unless defined $path;
	$path =~ s{/{2,}}{/}g;
	$path =~ s{\A/+}{};
	return $path;
}
# }}}

# retire_command - the safe command that moves an old seal copy aside {{{
# safe move -d keeps every version at the new path, so retiring a copy
# never loses what may be the only shares of a cluster. $target is the
# deploying vault's safe target.
sub retire_command {
	my ($target, $path) = @_;
	$target = '<deploying-vault-target>' unless defined($target) && length($target);
	my $moved = safe_path($path);
	return "safe -T $target move -d $moved $moved-retired";
}
# }}}

sub seal_threshold {
	my ($threshold) = @_;
	return defined($threshold) ? 0 + $threshold : $DEFAULT_THRESHOLD;
}
# }}}

# url_host - the lowercased host of a URL, or undef {{{
# Any user:password@ part is skipped, and an IPv6 host keeps its brackets.
sub url_host {
	my ($url) = @_;
	return undef unless defined($url) && $url =~ m{\A\s*[a-z][a-z0-9+.-]*://(?:[^@/\s]*@)?(\[[^\]]+\]|[^:/\s]+)}i;
	return lc $1;
}
# }}}

# url_base - scheme, host, and port of a URL, with no userinfo or path {{{
sub url_base {
	my ($url) = @_;
	return undef unless defined($url)
		&& $url =~ m{\A\s*([a-z][a-z0-9+.-]*)://(?:[^@/\s]*@)?(\[[^\]]+\]|[^:/\s]+)(:[0-9]+)?}i;
	return lc($1) . '://' . lc($2) . ($3 // '');
}
# }}}

# node_url - the API URL of a node at an address {{{
sub node_url {
	my ($ip) = @_;
	$ip =~ s/\A\[|\]\z//g;
	return 'https://' . ($ip =~ /:/ ? "[$ip]" : $ip);
}
# }}}

# canonical_ip - an IPv4 or IPv6 address in canonical form, or undef {{{
sub canonical_ip {
	my ($ip) = @_;
	return undef unless defined($ip) && !ref($ip);
	$ip =~ s/\A\s+|\s+\z//g;
	$ip =~ s/\A\[|\]\z//g;
	for my $family (Socket::AF_INET(), Socket::AF_INET6()) {
		my $packed = Socket::inet_pton($family, $ip);
		return Socket::inet_ntop($family, $packed) if defined($packed);
	}
	return undef;
}
# }}}

# resolve_host - the canonical IP addresses a host stands for {{{
# An address comes back canonical, and a name is resolved to every address
# it has, as Genesis core does for the secrets vault.  Returns the empty list
# when nothing resolves.
sub resolve_host {
	my ($host) = @_;
	return () unless defined($host) && !ref($host) && length($host);
	my $ip = canonical_ip($host);
	return ($ip) if defined($ip);
	my %seen;
	return grep { defined($_) && !$seen{$_}++ } map { canonical_ip($_) } _lookup_name($host);
}

sub _lookup_name {
	my ($name) = @_;
	my ($err, @found) = Socket::getaddrinfo($name, undef, { socktype => Socket::SOCK_STREAM() });
	return () if $err;
	return map {
		my ($name_err, $address) = Socket::getnameinfo($_->{addr}, Socket::NI_NUMERICHOST());
		$name_err ? () : ($address);
	} @found;
}
# }}}

# deploying_vault_is_cluster - whether the deploying vault is this OpenBAO {{{
# Takes the env, the deploying vault's URL, and these options:
#   nodes        addresses of this cluster's nodes (BOSH IPs, static IPs)
#   vault_nodes  further URLs the deploying vault answers on (Strongbox)
#   health       sub taking a base URL and returning its sys/health answer
#
# Both sides are resolved to canonical addresses.  The cluster's side is
# its node addresses and params.openbao_domain, which defaults to
# openbao.bosh as meta.domain does.  That is wider than Genesis core's own
# test, which compares only static IPs (see genesis_unseals_after_deploy),
# so a match here makes a read or a write safer by skipping it, and never
# lets a deploy go ahead on its own.  When the addresses do not meet and a
# health sub is given, the deploying vault's cluster_id is compared with each
# node's, which catches a load balancer or VIP in front of this cluster.
# The env-name safe target is not used, because it can point anywhere.
#
# Returns 1 when the deploying vault is this cluster, 0 when it is somewhere
# else, and undef when it cannot tell: the deploying vault's host does not
# resolve, nothing is known of this cluster's addresses, or the deploying
# vault reports a cluster_id while a node that could share it is silent.
# Each caller takes its own safe side on undef.
our $DEFAULT_DOMAIN = 'openbao.bosh';

sub deploying_vault_is_cluster {
	my ($env, $vault_url, %o) = @_;

	my %vault_addr = map { ($_ => 1) }
		map { resolve_host(url_host($_)) }
		grep { defined && !ref } ($vault_url, @{ $o{vault_nodes} // [] });
	return undef unless %vault_addr;

	my $domain = eval { $env->lookup('params.openbao_domain', undef) };
	$domain = $DEFAULT_DOMAIN unless defined($domain) && !ref($domain) && length($domain);
	my @nodes = grep { defined && !ref && length } @{ $o{nodes} // [] };
	my %cluster_addr = map { ($_ => 1) } map { resolve_host($_) } (@nodes, $domain);
	return 1 if grep { $cluster_addr{$_} } keys %vault_addr;

	# Every node of a cluster reports the same cluster_id once it is open.
	# One node that reports another id places the deploying vault elsewhere,
	# and so does a cluster whose every node answers sealed or uninitialized,
	# because none of them can be the open vault that reported an id. A node
	# that is silent may be that open vault, behind a load balancer, so
	# without an id from any node such a node leaves the answer unknown.
	if (ref($o{health}) eq 'CODE' && @nodes) {
		my $vault_id = _cluster_id($o{health}->(url_base($vault_url)));
		if (defined $vault_id) {
			my ($known, $unaccounted) = (0, 0);
			for my $node (@nodes) {
				my $health = $o{health}->(node_url($node));
				my $id = _cluster_id($health);
				if (defined $id) {
					return 1 if $id eq $vault_id;
					$known++;
				} elsif (!_closed($health)) {
					$unaccounted++;
				}
			}
			return undef if $unaccounted && !$known;
		}
	}

	return %cluster_addr ? 0 : undef;
}

# genesis_unseals_after_deploy - whether Genesis core unseals this cluster {{{
# Takes the env, the deploying vault's URL, and these options:
#   nodes        this cluster's static IPs, from the manifest
#   vault_nodes  further URLs the deploying vault answers on (safe status)
#
# Genesis core fetches unseal keys before a deploy, and unseals after it,
# only when it decides the deploy may seal its own secrets vault.  For a
# kit that provides the vault service, that means one of the kit's static
# IPs is among the resolved addresses of the vault URL and of the nodes safe
# status lists, unless genesis.unseal_vault_after_deploy says otherwise.
# This applies the same test, so a match through openbao_domain or a
# cluster_id alone, which Genesis core never makes, does not count.  A set
# genesis.unseal_vault_after_deploy that is false stops it, and one that is
# true still needs the static IP match, because Genesis then unseals the
# deploying vault, whatever it is.  Returns 1 or 0.
sub genesis_unseals_after_deploy {
	my ($env, $vault_url, %o) = @_;

	my $explicit = eval { $env->lookup('genesis.unseal_vault_after_deploy', undef) };
	return 0 if defined($explicit) && !_true($explicit);

	my %vault_addr = map { ($_ => 1) }
		map { resolve_host(url_host($_)) }
		grep { defined && !ref } ($vault_url, @{ $o{vault_nodes} // [] });
	my @static = grep { defined } map { canonical_ip($_) } @{ $o{nodes} // [] };
	return (grep { $vault_addr{$_} } @static) ? 1 : 0;
}

# _true - a setting's truth, where the words false, no, and off are false {{{
sub _true {
	my ($v) = @_;
	return 0 unless defined $v;
	return $v ? 1 : 0 if ref($v);
	return 0 if $v =~ /\A\s*(?:|0|false|no|off)\s*\z/i;
	return 1;
}
# }}}
# }}}

# _closed - whether a sys/health answer says the node is sealed or uninitialized {{{
sub _closed {
	my ($health) = @_;
	return 0 unless ref($health) eq 'HASH';
	return 1 if exists($health->{sealed}) && _true($health->{sealed});
	return 1 if exists($health->{initialized}) && !_true($health->{initialized});
	return 0;
}
# }}}

sub _cluster_id {
	my ($health) = @_;
	return undef unless ref($health) eq 'HASH';
	my $id = $health->{cluster_id};
	return defined($id) && !ref($id) && length($id) ? $id : undef;
}
# }}}

# static_ips - the static IPs a manifest's instance groups claim {{{
# BOSH accepts a single address or an IPv4 range such as
# "10.0.0.5 - 10.0.0.7", and each address of a range comes back on its own.
sub static_ips {
	my ($instance_groups) = @_;
	return () unless ref($instance_groups) eq 'ARRAY';
	return map { _expand_static_ip($_) }
		map { @{ ref($_->{static_ips}) eq 'ARRAY' ? $_->{static_ips} : [] } }
		grep { ref($_) eq 'HASH' }
		map { @{ ref($_->{networks}) eq 'ARRAY' ? $_->{networks} : [] } }
		grep { ref($_) eq 'HASH' } @$instance_groups;
}

sub _expand_static_ip {
	my ($entry) = @_;
	return () unless defined($entry) && !ref($entry);
	if ($entry =~ /\A\s*([0-9.]+)\s*-\s*([0-9.]+)\s*\z/) {
		my ($from, $to) = map { Socket::inet_pton(Socket::AF_INET(), $_) } ($1, $2);
		return () unless defined($from) && defined($to);
		my ($lo, $hi) = (unpack('N', $from), unpack('N', $to));
		return () if $hi < $lo || $hi - $lo > 4095;
		return map { Socket::inet_ntop(Socket::AF_INET(), pack('N', $_)) } $lo .. $hi;
	}
	my $ip = canonical_ip($entry);
	return defined($ip) ? ($ip) : ();
}
# }}}

# name_target - point a safe alias at a node, keeping the current target {{{
# `safe target URL ALIAS` also makes ALIAS safe's current target.  When a
# repo names no secrets provider, Genesis checks the current target before
# every command and stops when it is sealed, so an alias left current on a
# new cluster stops every later command, the do unseal init prints among
# them.  This asks safe for its current target first, the way Genesis
# does, with VAULT_ADDR and SAFE_TARGET cleared, names the node, and then
# makes that target current again.  When there was none, or it was the
# alias itself, the fallback, the deploying vault, becomes current.
#
# Takes the caller's run, so its tests see each command.  Returns the exit
# code of the command that names the node, and the target that is current
# afterwards, or undef when none could be made current.
sub name_target {
	my ($run, $alias, $url, $fallback) = @_;
	my %clear = (env => { VAULT_ADDR => '', SAFE_TARGET => '' }, stderr => 0);

	my ($json) = $run->({ %clear }, 'safe', 'target', '--json');
	my $was = eval { JSON::PP::decode_json($json // '') };
	my $before = ref($was) eq 'HASH' ? ($was->{name} || $was->{url}) : undef;

	my (undef, $rc) = $run->({ %clear }, 'safe', 'target', '--no-strongbox', $url, '-k', $alias);

	my $back = defined($before) && $before ne $alias ? $before : $fallback;
	return ($rc // 1, undef) unless defined($back) && $back =~ /\S/;
	my (undef, $back_rc) = $run->({ %clear }, 'safe', 'target', $back);
	return ($rc // 1, defined($back_rc) && $back_rc == 0 ? $back : undef);
}
# }}}

# read_secret - read a secret from a vault, and say why a read did not finish {{{
# Returns the secret, or undef when nothing is stored there, and a second
# value that is undef for a read that finished, 'denied' when the vault
# refused it, and 'failed' for any other failure.  What the vault said is
# never repeated.
#
# A real Service::Vault is read with quiet_safe, never with its own get or
# read_flattened_secret.  Those ask Genesis not to trace safe's output, but
# Genesis 3.2.0 and some later builds then parse it with load_yaml, which
# runs spruce through the traced run and writes the parsed secret, every
# share in it, to a TRACE log.  safe exists runs first, and get runs only
# on a secret that it says is there, so a failed get is never read as
# nothing stored.
#
# Any other provider is read through its own methods: read_flattened_secret
# when it has one, and otherwise exists and then get.
sub read_secret {
	my ($vault, $path) = @_;
	return (undef, 'failed') unless ref($vault) && defined($path);
	if (!_is_service_vault($vault) && $vault->can('read_flattened_secret')) {
		my $data = eval { $vault->read_flattened_secret($path) };
		return (undef, read_failure($@)) if $@;
		return (ref($data) eq 'HASH' && %$data ? $data : undef, undef);
	}
	my ($exists, $failed) = secret_exists($vault, $path);
	return (undef, $failed) unless defined $exists;
	return (undef, undef) unless $exists;
	return _quiet_get($vault, $path) if _is_service_vault($vault);
	my $data = eval { $vault->get($path) };
	return (undef, read_failure($@)) if $@;
	return (undef, 'failed') unless ref($data) eq 'HASH' && %$data;
	return ($data, undef);
}
# }}}

# secret_exists - whether a vault holds a secret at a path {{{
# Returns 1 or 0, or undef with 'denied' or 'failed' when the check did not
# finish.  Service::Vault's has answers false for a check that failed in
# Genesis 3.2.0 and in some later builds, and read_flattened_secret reads,
# and so logs, the whole secret, so a real vault is asked with safe exists,
# which exits 0 for a secret that is there and 1 with nothing on stderr
# for one that is not, and prints an error for anything else.
sub secret_exists {
	my ($vault, $path) = @_;
	return (undef, 'failed') unless ref($vault) && defined($path);
	if (!_is_service_vault($vault) && $vault->can('read_flattened_secret')) {
		my $data = eval { $vault->read_flattened_secret($path) };
		return (undef, read_failure($@)) if $@;
		return (defined($data) ? 1 : 0, undef);
	}
	my ($out, $rc, $err) = _is_service_vault($vault)
		? quiet_safe($vault, {}, 'exists', _safe_arg($path))
		: eval { $vault->query({ stderr => 0 }, 'exists', $path) };
	return (undef, read_failure($@)) if $@;
	return (1, undef) if defined($rc) && $rc == 0;
	my $said = join("\n", grep { /\S/ && !/\AWARNING: TLS certificate verification disabled/ }
		map { s/\A\s+|\s+\z//gr } split(/\n/, ($err // '') . "\n" . ($out // '')));
	return (0, undef) if defined($rc) && $rc == 1 && $said eq '';
	return (undef, read_failure($said));
}
# }}}

# _quiet_get - read a secret that safe exists found, out of every log {{{
# safe prints the secret as YAML, and spruce turns it into JSON, both
# through quiet_run.  A read that fails or answers anything but a map of
# keys is a failure.
sub _quiet_get {
	my ($vault, $path) = @_;
	my ($yaml, $rc, $err) = quiet_safe($vault, {}, 'get', _safe_arg($path));
	return (undef, read_failure($err)) if !defined($rc) || $rc != 0;
	return (undef, 'failed') unless defined($yaml) && $yaml =~ /\S/;
	my ($json, $jrc) = quiet_run({ stdin => $yaml }, 'spruce', 'json');
	return (undef, 'failed') if !defined($jrc) || $jrc != 0;
	my $data = eval { JSON::PP::decode_json($json) };
	return (undef, 'failed') unless ref($data) eq 'HASH' && %$data;
	return ($data, undef);
}
# }}}

# _is_service_vault - whether a provider is Genesis's own Service::Vault {{{
sub _is_service_vault {
	my ($vault) = @_;
	return Scalar::Util::blessed($vault) && $vault->isa('Service::Vault') ? 1 : 0;
}
# }}}

# _safe_arg - a path as safe reads it, with : and ^ escaped {{{
# safe splits a path at its last unescaped colon and reads a trailing ^N
# as a version.  An ordinary path is passed as it is.
sub _safe_arg {
	my ($path) = @_;
	return $path =~ /[\\:^]/ ? $path =~ s/([\\:^])/\\$1/gr : $path;
}
# }}}

# quiet_safe - run safe against a vault, out of every Genesis log {{{
# Targets the vault the way Service::Vault's query does, with SAFE_TARGET
# set to its ref and safe's DEBUG off.  Returns what quiet_run returns.
sub quiet_safe {
	my ($vault, $opts, @args) = @_;
	my %env = (DEBUG => '', SAFE_TARGET => scalar($vault->ref), %{ ($opts || {})->{env} || {} });
	return quiet_run({ %{ $opts || {} }, env => \%env }, 'safe', @args);
}
# }}}

# quiet_run - run a command through the kit's own pipes {{{
# Genesis's run traces the command and, at TRACE, what it printed, so
# anything that carries a share runs here instead.  It runs no shell and
# logs nothing.  stdin goes through a pipe, never a file.  env sets each
# variable it names, and an undef value removes one.  Returns the output,
# the exit code, and what the command printed on stderr, with an exit code
# of -1 when the command could not start or died by a signal.
sub quiet_run {
	my ($opts, @cmd) = @_;
	$opts ||= {};
	local %ENV = %ENV;
	my $env = $opts->{env} || {};
	for my $name (keys %$env) {
		if (defined $env->{$name}) { $ENV{$name} = $env->{$name} } else { delete $ENV{$name} }
	}
	local $SIG{PIPE} = 'IGNORE';

	my ($in, $out, $err) = (Symbol::gensym(), Symbol::gensym(), Symbol::gensym());
	my $pid = eval { IPC::Open3::open3($in, $out, $err, @cmd) };
	return (undef, -1, "could not run $cmd[0]") unless $pid;

	my $pending = defined($opts->{stdin}) ? "$opts->{stdin}" : '';
	my $reading = IO::Select->new($out, $err);
	my $writing = IO::Select->new;
	if (length $pending) { $writing->add($in) } else { close($in) }
	my %got = (out => '', err => '');
	while ($reading->count || $writing->count) {
		my ($r, $w) = IO::Select->select($reading, $writing, undef);
		for my $fh (@{ $w || [] }) {
			my $n = syswrite($fh, $pending, 65536);
			substr($pending, 0, $n) = '' if defined $n;
			next if defined($n) && length($pending);
			$writing->remove($fh);
			close($fh);
		}
		for my $fh (@{ $r || [] }) {
			my $n = sysread($fh, my $chunk, 65536);
			if ($n) {
				$got{ $fh == $out ? 'out' : 'err' } .= $chunk;
				next;
			}
			$reading->remove($fh);
			close($fh);
		}
	}
	waitpid($pid, 0);
	my $rc = ($? & 127) ? -1 : $? >> 8;
	return ($got{out}, $rc, $got{err});
}
# }}}

# read_failure - 'denied' when a vault refused a read, otherwise 'failed' {{{
sub read_failure {
	my ($said) = @_;
	return (($said // '') =~ /permission denied|\b403\b|forbidden/i) ? 'denied' : 'failed';
}
# }}}

# seal_key_values - the key1..keyN values of a seal keys secret, in order {{{
# Values that are not well-formed shares are dropped.  Never logs a value.
sub seal_key_values {
	my ($data) = @_;
	return [] unless ref($data) eq 'HASH';
	my @names = sort { ($a =~ /(\d+)$/)[0] <=> ($b =~ /(\d+)$/)[0] }
		grep { /^key\d+$/ } keys %$data;
	return [ grep { defined($_) && !ref($_) && /\A[A-Za-z0-9+\/=]+\z/ } map { $data->{$_} } @names ];
}
# }}}

# seal_key_report - the usable keys of a seal keys secret, and the unusable {{{
# Takes the secret as read.  Returns { keys => [...], bad => [...] }: keys
# holds each key1..keyN value that is_share accepts once, trimmed, in key
# order, and bad names each key whose value is empty or not a share.  A key
# copied twice counts once, because it unseals only once.  Never logs a
# value.
sub seal_key_report {
	my ($data) = @_;
	my (@keys, @bad, %seen);
	return { keys => [], bad => [] } unless ref($data) eq 'HASH';
	for my $name (sort { ($a =~ /(\d+)$/)[0] <=> ($b =~ /(\d+)$/)[0] } grep { /^key\d+$/ } keys %$data) {
		my $value = $data->{$name};
		$value =~ s/\A\s+|\s+\z//g if defined($value) && !ref($value);
		unless (is_share($value)) {
			push @bad, $name;
			next;
		}
		push @keys, $value unless $seen{ _share_bytes($value) }++;
	}
	return { keys => \@keys, bad => \@bad };
}
# }}}

# is_share - whether a value is an unseal share as OpenBao prints one {{{
# OpenBao splits a 32-byte key into shares of 33 bytes, and an init that
# asks for a single share gets the 32-byte key itself.  It prints each in
# hex and in base64, and safe init stores the hex.  So a share is 66 or 64
# hex digits, or 44 base64 characters that decode to 33 or 32 bytes, and a
# stray word such as "true" under a key name is not one.
sub is_share {
	my ($value) = @_;
	return 0 unless defined($value) && !ref($value);
	return 1 if $value =~ /\A[0-9a-fA-F]{64}(?:[0-9a-fA-F]{2})?\z/;
	return 0 unless $value =~ m{\A[A-Za-z0-9+/]{43}[A-Za-z0-9+/=]\z};
	my $length = length(decode_base64($value));
	return ($length == 33 || $length == 32) ? 1 : 0;
}
# }}}

# share_digests - the SHA-256 digests of a seal keys secret's usable keys {{{
# Returns a set, { digest => 1 }, so two copies can be compared without
# keeping a value.  The digests stay in memory and are never logged.
sub share_digests {
	my ($data) = @_;
	return { map { (sha256_hex(_share_bytes($_)) => 1) } @{ seal_key_report($data)->{keys} } };
}
# }}}

# _share_bytes - the bytes a share encodes {{{
# OpenBao prints each share both in hex and in base64, and either can be
# stored, so the two copies are compared by the bytes they encode.  A
# share of 64 or 66 hex digits is hex, and a share of 44 characters is
# base64, which is_share has already checked.
sub _share_bytes {
	my ($value) = @_;
	return pack('H*', $value) if $value =~ /\A[0-9a-fA-F]{64}(?:[0-9a-fA-F]{2})?\z/;
	return decode_base64($value);
}
# }}}

# unmatched_keys - the usable keys of a copy that another copy does not hold {{{
# Takes a seal keys secret as read and the share_digests of another copy.
# Returns the names of the usable keys whose digest the other copy lacks,
# in key order.  Neither a value nor a digest is returned or logged.
sub unmatched_keys {
	my ($data, $digests) = @_;
	return () unless ref($data) eq 'HASH' && ref($digests) eq 'HASH';
	return grep {
		my $value = $data->{$_};
		$value =~ s/\A\s+|\s+\z//g if defined($value) && !ref($value);
		is_share($value) && !$digests->{ sha256_hex(_share_bytes($value)) };
	} sort { ($a =~ /(\d+)$/)[0] <=> ($b =~ /(\d+)$/)[0] } grep { /^key\d+$/ } keys %$data;
}
# }}}

sub _present { defined($_[0]) && !ref($_[0]) && $_[0] =~ /\S/ }

1;
# vim: set ts=2 sw=2 sts=2 noet fdm=marker foldlevel=1:
