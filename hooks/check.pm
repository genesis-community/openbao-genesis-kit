package Genesis::Hook::Check::Openbao v2.0.1;

use v5.20;
use warnings;

BEGIN {push @INC, $ENV{GENESIS_LIB} ? $ENV{GENESIS_LIB} : $ENV{HOME}.'/.genesis/lib'}

use parent qw(Genesis::Hook::Check);

use Genesis qw/info/;
use File::Basename qw(dirname);

require(dirname(__FILE__) . '/_seal_custody.pm');

sub init {
  my ($class, %ops) = @_;
  my $obj = $class->SUPER::init(%ops);
  $obj->check_minimum_genesis_version('3.2.0');
  return $obj;
}

sub perform {
  my ($self) = @_;
  my $ok = 1;

  # Cloud Config checks
  if ($ENV{GENESIS_CLOUD_CONFIG}) {
    $self->start_check("Checking cloud config");

    my @errors;
    # TODO: Requires newer Genesis API (missing_cloud_config_keys)
    #push @errors, $self->env->missing_cloud_config_keys(
    #  vm_type   => [$self->env->lookup('params.openbao_vm_type',   'default')],
    #  network   => [$self->env->lookup('params.openbao_network',   'openbao')],
    #  disk_type => [$self->env->lookup('params.openbao_disk_type', 'default')]
    #);

    if (@errors) {
      $self->check_result(0, join("\n", @errors));
      $ok = 0;
    } else {
      $self->check_result(1);
    }
  }

  # Holder mode: each unseal share is encrypted to a named holder's PGP key at
  # init, so a malformed holder list is refused before anything is deployed.
  my $holders   = $self->env->lookup('params.seal_holders');
  my $threshold = $self->env->lookup('params.seal_threshold');
  if (defined($holders) || defined($threshold)) {
    $self->start_check('seal-holders');
    my @errors = Genesis::Hook::_seal_custody::Openbao::seal_holder_errors($holders, $threshold);
    if (@errors) {
      $self->check_result('seal-holders', 'failed', join("; ", @errors));
      $ok = 0;
    } else {
      $self->check_result('seal-holders', 'passed');
    }
  }

  return $self->done($ok);
}

1;
