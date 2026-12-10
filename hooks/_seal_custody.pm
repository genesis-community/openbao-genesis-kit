package Genesis::Hook::Openbao::SealCustody;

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

	my (@errors, %first_with);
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

		push @errors, "$label has a pgp_public_key that is not base64 of the binary key, with no spaces or line breaks"
			if _present($holder->{pgp_public_key})
			&& $holder->{pgp_public_key} !~ m{\A[A-Za-z0-9+/]+={0,2}\z};
	}

	my $count = scalar(@$holders);
	push @errors, "params.seal_holders names $count holder(s), and holder mode needs at least $MIN_HOLDERS holders"
		if $count < $MIN_HOLDERS;

	my $t = defined($threshold) ? $threshold : $DEFAULT_THRESHOLD;
	push @errors, "params.seal_threshold must be a whole number between 2 and $count, the number of holders"
		unless !ref($t) && $t =~ /\A[0-9]+\z/ && $t >= 2 && $t <= $count;

	return @errors;
}
# }}}

# seal_threshold - the threshold holder mode uses {{{
sub seal_threshold {
	my ($threshold) = @_;
	return defined($threshold) ? 0 + $threshold : $DEFAULT_THRESHOLD;
}
# }}}

# url_host - the lowercased host of a URL, or undef {{{
sub url_host {
	my ($url) = @_;
	return undef unless defined($url) && $url =~ m{\A\s*[a-z][a-z0-9+.-]*://(\[[^\]]+\]|[^:/\s]+)}i;
	return lc $1;
}
# }}}

# url_names_one_of - true when a URL's host is one of the given hosts {{{
# Used to tell whether the deploying vault is the OpenBAO this kit deploys,
# in which case reading shares from it would read an in-cluster copy.
sub url_names_one_of {
	my ($url, @hosts) = @_;
	my $host = url_host($url);
	return 0 unless defined $host;
	my $bare = sub { lc($_[0]) =~ s{\A\[|\]\z}{}gr };
	return (grep { defined($_) && $bare->($_) eq $bare->($host) } @hosts) ? 1 : 0;
}
# }}}

# deploying_vault_is_cluster - true when the deploying vault is this OpenBAO {{{
# Takes the env, the deploying vault's URL, and any addresses the caller
# already knows for this cluster's nodes.  The env's safe target and
# params.openbao_domain are added here.  A share read from a deploying vault
# that is this cluster would be an in-cluster copy, which the kit never
# reads.  Every lookup is guarded, so a missing piece only narrows the check.
sub deploying_vault_is_cluster {
	my ($env, $vault_url, @addresses) = @_;
	return 0 unless defined url_host($vault_url);

	my @hosts = grep { defined && !ref && length } @addresses;
	if (Service::Vault->can('find_by_target')) {
		push @hosts, map { url_host(eval { $_->url }) } eval { Service::Vault->find_by_target($env->name) };
	}
	push @hosts, scalar(eval { $env->lookup('params.openbao_domain', undef) });
	return url_names_one_of($vault_url, grep { defined && !ref && length } @hosts);
}
# }}}

# static_ips - the static IPs a manifest's instance groups claim {{{
sub static_ips {
	my ($instance_groups) = @_;
	return () unless ref($instance_groups) eq 'ARRAY';
	return map { @{ ref($_->{static_ips}) eq 'ARRAY' ? $_->{static_ips} : [] } }
		grep { ref($_) eq 'HASH' }
		map { @{ ref($_->{networks}) eq 'ARRAY' ? $_->{networks} : [] } }
		grep { ref($_) eq 'HASH' } @$instance_groups;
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

sub _present { defined($_[0]) && !ref($_[0]) && $_[0] =~ /\S/ }

1;
# vim: set ts=2 sw=2 sts=2 noet fdm=marker foldlevel=1:
