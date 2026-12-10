package FakeBosh;

# What Genesis's BOSH connection hands a hook for `vms --json`, so tests
# answer the way the real director does. $env->bosh->execute returns
# ($out, $rc, $err) in list context, with the director's JSON on stdout:
# one table whose rows carry the IPs as a string, and Blocks and Lines
# beside it.
#
#   FakeBosh::vms_json(@ips) is that JSON for one node per IP.
#   FakeBosh::unknown_alias_json($alias) is what a raw `bosh -e ALIAS`
#   prints, with exit 1 and nothing on stderr, when no ~/.bosh/config
#   entry names ALIAS. bosh then takes the alias for a hostname.
#   FakeBosh->new(%o) is a bosh object for a mock env. Its execute answers
#   `vms --json` with vms_json(@{$o{ips}}), or with $o{fail} as
#   ($out, $rc, $err) when that is set, and records every command in
#   calls. Its alias and deployment are what Service::BOSH reports, so a
#   hook that builds its own bosh command line gets as far as running it.

use v5.20;
use warnings;
use JSON::PP;

sub vms_json {
	my (@ips) = @_;
	my $n = 0;
	my @rows = map {
		{
			active        => 'true',
			az            => 'z1',
			instance      => sprintf( 'openbao/%08x-0000-4000-8000-%012x', ++$n, $n ),
			ips           => $_,
			process_state => 'running',
			vm_cid        => sprintf( 'vm-%d', 100 + $n ),
			vm_type       => 'default',
		}
	} @ips;
	return JSON::PP->new->canonical->pretty->encode( {
		Tables => [ {
			Content => 'vms',
			Header  => {
				active => 'Active', az => 'AZ', instance => 'Instance', ips => 'IPs',
				process_state => 'Process State', vm_cid => 'VM CID', vm_type => 'VM Type',
			},
			Rows  => \@rows,
			Notes => undef,
		} ],
		Blocks => undef,
		Lines  => [ 'Using environment \'https://10.0.0.6:25555\' as client \'admin\'', 'Task 1. Done', 'Succeeded' ],
	} ) =~ s/\s+$//r;
}

sub unknown_alias_json {
	my ($alias) = @_;
	return JSON::PP->new->canonical->pretty->encode( {
		Tables => undef,
		Blocks => undef,
		Lines  => [
			"Fetching info:\n  Performing request GET 'https://$alias:25555/info':\n    Performing GET request:\n"
				. "      Retry: Get \"https://$alias:25555/info\": dial tcp: lookup $alias: no such host",
			'Exit code 1',
		],
	} ) =~ s/\s+$//r;
}

sub new {
	my ( $class, %o ) = @_;
	return bless { %o, calls => [] }, $class;
}

sub execute {
	my ( $self, @cmd ) = @_;
	shift @cmd if ref( $cmd[0] ) eq 'HASH';
	push @{ $self->{calls} }, join( ' ', @cmd );
	return @{ $self->{fail} } if $self->{fail};
	return ( vms_json( @{ $self->{ips} // [] } ), 0, '' ) if "@cmd" eq 'vms --json';
	return ( '', 1, "unexpected bosh command: @cmd" );
}

sub calls      { @{ $_[0]{calls} } }
sub alias      { $_[0]{alias} // 'ocfp-lab-mgmt' }
sub deployment { $_[0]{deployment} // 'lab-openbao-openbao' }

1;
