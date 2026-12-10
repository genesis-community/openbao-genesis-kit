#!/usr/bin/env perl
# The hooks hand secrets to run() with redact_output and output => 'conceal',
# and they leave the unseal of a self-hosted vault to Genesis core, so they
# need Genesis 3.2.0. kit.yml and every hook's own check must say so, and
# say the same thing, so no hook runs on a Genesis that would trace a share.

use v5.20;
use warnings;
use FindBin;
use Test::More;

my $root = "$FindBin::Bin/..";

open( my $fh, '<', "$root/kit.yml" ) or die "cannot read kit.yml: $!";
my ($kit_min) = map { /^genesis_version_min:\s*["']?([0-9.]+)/ ? $1 : () } <$fh>;
close $fh;
is( $kit_min, '3.2.0', 'kit.yml asks for Genesis 3.2.0' );

for my $hook ( sort glob("$root/hooks/*.pm") ) {
	open( my $h, '<', $hook ) or die "cannot read $hook: $!";
	my @mins = map { /check_minimum_genesis_version\(\s*'([^']+)'\s*\)/ ? $1 : () } <$h>;
	close $h;
	next unless @mins;
	my $name = $hook =~ s{.*/}{}r;
	is_deeply( [ sort { $a cmp $b } keys %{ { map { ( $_ => 1 ) } @mins } } ], [$kit_min // ''], "$name checks the same minimum as kit.yml" );
}

done_testing;
