package Genesis::Hook::PreDeploy::Openbao v1.2.0;

use v5.20;
use warnings;

# Only needed for development
BEGIN {push @INC, $ENV{GENESIS_LIB} ? $ENV{GENESIS_LIB} : $ENV{HOME}.'/.genesis/lib'}

use parent qw(Genesis::Hook);

use Genesis qw/info run mkfile_or_fail/;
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
# copy an in-cluster one.
sub _keys_from_deploying_vault {
	my ($self) = @_;
	my $env = $self->env;

	my $path = eval { $env->secrets_base() . 'vault/seal/keys' };
	return () unless $path;
	my $service = eval { $env->secrets_store->service };
	return () unless $service;

	my @static_ips = Genesis::Hook::Openbao::SealCustody::static_ips(
		scalar(eval { $env->manifest_lookup('instance_groups', []) })
	);
	if (Genesis::Hook::Openbao::SealCustody::deploying_vault_is_cluster($env, scalar(eval { $service->url }), @static_ips)) {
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

1;
# vim: set ts=2 sw=2 sts=2 noet fdm=marker foldlevel=1:
