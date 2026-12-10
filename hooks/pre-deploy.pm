package Genesis::Hook::PreDeploy::Openbao v1.2.0;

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
	$obj->check_minimum_genesis_version('3.1.0');
	return $obj;
}
# }}}

# perform - Main hook execution {{{
sub perform {
	my ($self) = @_;

	# Read the unseal keys for post-deploy unsealing. They come only from the
	# backup copy the init addon wrote to the deploying vault, and only when
	# that vault is somewhere other than this OpenBAO, because the kit never
	# reads a share from inside the cluster the share unseals.
	$self->env->notify(" #iu{pre-deploy}: Retrieving unseal keys for post-deploy unsealing");
	my ($keys, $source) = $self->_keys_from_deploying_vault;

	unless ($keys && @$keys) {
		info(
			'[[  - #Yr{#@{!} warning} >>no unseal keys found in the deploying vault - '.
			'automatic unseal will not be available'
		);
		return $self->done(1);
	}

	info(
		'[[  - >>found %d unseal keys at '.
		'[#C{%s}:key[1-N]] - '.
		'automatic unseal will be available after deployment',
		scalar(@$keys), $source
	);
	mkfile_or_fail($ENV{GENESIS_PREDEPLOY_DATAFILE}, join("\n", @$keys));

	return $self->done(1);
}
# }}}

# _keys_from_deploying_vault - read the init addon's backup copy {{{
# The init addon writes the keys under this env's secrets_base in the
# deploying vault. Returns (\@keys, $path), or an empty list when there is no
# copy, or when the deploying vault is this OpenBAO, which would make the
# copy an in-cluster one. When the kit cannot tell whether the deploying
# vault is this OpenBAO, it reads nothing, because the safe side for a
# reader is never to touch what may be an in-cluster copy.
sub _keys_from_deploying_vault {
	my ($self) = @_;
	my $env = $self->env;

	my $path = eval { $env->secrets_base() . 'vault/seal/keys' };
	return () unless $path;
	my $service = eval { $env->secrets_store->service };
	return () unless $service;

	my $is_cluster = $self->_deploying_vault_is_cluster($service);
	unless (defined $is_cluster) {
		info(
			'[[  - #Yr{#@{!} warning} >>the kit cannot tell whether the deploying vault is this OpenBAO, '.
			'so it reads no unseal keys from it'
		);
		return ();
	}
	if ($is_cluster) {
		info(
			'[[  - #Yr{#@{!} warning} >>the deploying vault is this OpenBAO, and the kit never '.
			'reads unseal keys from the cluster they unseal'
		);
		return ();
	}

	my $data = eval { $service->get($path) };
	my $keys = Genesis::Hook::Openbao::SealCustody::seal_key_values($data);
	return () unless @$keys;
	return ($keys, $path);
}
# }}}

# _deploying_vault_is_cluster - 1, 0, or undef, as SealCustody decides {{{
sub _deploying_vault_is_cluster {
	my ($self, $service) = @_;
	return Genesis::Hook::Openbao::SealCustody::deploying_vault_is_cluster(
		$self->env, scalar(eval { $service->url }),
		nodes       => [ $self->_node_ips ],
		vault_nodes => [ $service->can('nodes') ? eval { $service->nodes } : () ],
		health      => sub { $self->_health(@_) },
	);
}
# }}}

# _node_ips - the static IPs of this cluster's nodes, from the manifest {{{
sub _node_ips {
	my ($self) = @_;
	return Genesis::Hook::Openbao::SealCustody::static_ips(
		scalar(eval { $self->env->manifest_lookup('instance_groups', []) })
	);
}
# }}}

# _health - the unauthenticated sys/health answer at a base URL, or undef {{{
# Answers are kept for the run, so each address is asked once.
sub _health {
	my ($self, $base) = @_;
	return undef unless defined $base;
	return $self->{health}{$base} if exists $self->{health}{$base};
	my @curl = ('curl', '-sk');
	push @curl, split(' ', $ENV{CURLOPTS}) if $ENV{CURLOPTS};
	push @curl, ('-m', $ENV{TIMEOUT} // 3, "$base/v1/sys/health");
	my ($out, $rc) = run({ stderr => 0 }, @curl);
	my $health = ($rc // 1) == 0 && $out ? eval { JSON::PP::decode_json($out) } : undef;
	return $self->{health}{$base} = ref($health) eq 'HASH' ? $health : undef;
}
# }}}

1;
# vim: set ts=2 sw=2 sts=2 noet fdm=marker foldlevel=1:
