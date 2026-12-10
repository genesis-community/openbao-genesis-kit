#!/usr/bin/env perl
# The hooks need the Genesis 3.2 line, so kit.yml and every hook's own
# check ask for 3.2.0, and say the same thing. That floor does not prove
# the two later commits the kit also relies on, 314a44d0 (output =>
# 'conceal') and 3881533f (Genesis core unseals every node after a
# deploy), because no tagged release carries both yet. Instead of
# trusting the floor, the kit never sends a share on stderr, which
# Genesis 3.2.0 writes to the trace, and pre-deploy checks for the
# method 3881533f added before it leaves an unseal to Genesis.
# MANUAL.md states what each build honors, and the floor moves to the
# first release that carries both commits.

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
