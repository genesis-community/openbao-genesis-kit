<!--- Release Notes for v2.0.0 -- Do not move --->
# OpenBao Genesis Kit v2.0.0

This is a major release. Please read the breaking changes before upgrading an environment that an earlier kit deployed.

## Breaking Changes

- **A Genesis built from v3.2.x-dev is required.** The kit's minimum moves up from 3.1.0 to 3.2.0, and the only builds that pass that check today come from the v3.2.x-dev branch at or after commit 3881533f. No v3.2.0 tag exists yet, and the release candidate tags fail the kit's version check. Build Genesis from that branch before you point an environment at this kit.

- **The unseal shares no longer live inside the OpenBao cluster.** Version 1.2.0 kept them at `secret/vault/seal/keys` in the cluster itself. Init now writes them to the deploying vault at `<secrets_base>vault/seal/keys`, and every read comes from there. When a different vault deploys this one and an older kit initialized the cluster, pre-deploy refuses to deploy an initialized cluster that has no outside copy. For that environment, follow "Removing an existing in-cluster copy" in MANUAL.md before the first deploy. Copy the shares out, compare the digests, deploy, and then destroy the in-cluster paths. Setting `OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes` overrides the refusal, but then the keys must be entered by hand at every unseal.

  A cluster that is its own deploying vault must not follow those steps. Genesis reads `secret/vault/seal/keys` inside that cluster before every deploy of it, and it stops when the path is missing, so the in-cluster copy stays until a Genesis build takes shares from the operator. On such a cluster pre-deploy hands the unseal to Genesis and refuses nothing, so the kit will not warn you before the copy is gone.

- **Pre-deploy refuses more states.** It now refuses a deploy in these cases.
  - The cluster is initialized, the deploying vault is this cluster, and Genesis will not unseal it, either because `genesis.unseal_vault_after_deploy` is `false` or because the Genesis build lacks 3881533f.
  - The exodus record is unreadable.
  - The outside copy holds fewer keys than the threshold, holds a stale key, or could not be read to the end.
  - The deploying vault holds both a plain copy and a handoff record, or only a handoff record outside holder mode.

  Each refusal prints its cause and the fix, so follow the message. `OPENBAO_DEPLOY_WITHOUT_OUTSIDE_COPY=yes` lifts these refusals as well.

- **Post-deploy now fails a deploy that leaves the cluster unusable.** It fails when an initialized cluster ends the deploy sealed on every node outside holder mode, and when init failed or was skipped on a cluster that was never initialized. Run the `genesis <env> do unseal` or `genesis <env> do init` command that the message names. Sites that unseal by hand can set `OPENBAO_DEPLOY_SEALED=yes` to allow a sealed end. A cluster that is its own deploying vault is the exception, because there post-deploy only warns when every node ends sealed, and it names `genesis <env> do unseal` as the next step.

- **Init refuses to run over existing state.** It stops when any node is already initialized or silent, when the deploying vault is this cluster or is unreachable, sealed, or unwritable, and when a copy of the shares already exists at either custody path. It writes a probe at `<secrets_base>vault/seal/init-preflight` and removes it again, so the deploying vault must accept that write.

- **Post-deploy creates a doomsday AppRole.** It stores `doomsday_approle_id`, `doomsday_approle_secret`, and `doomsday_approle_secret_accessor` in this environment's exodus data in the deploying vault. That vault must accept the write. Doomsday and Concourse log in with these values.

## Genesis Minimum

This kit requires a Genesis built from the v3.2.x-dev branch at or after commit 3881533f, which reports version 3.2.0. No v3.2.0 tag exists yet, and the release candidate tags fail the kit's version check, so a tagged release cannot run this kit today. The commit 3881533f makes Genesis unseal every node of a self-hosted cluster after a deploy, and pre-deploy refuses an initialized cluster on builds that lack it. The commit 314a44d0 keeps command output out of the trace. It does not change this requirement, because the kit passes shares only on stdout and stdin, so none of them reaches the trace on any build.

## BOSH Releases

The pins have not changed since v1.2.0.

| Release | Version | Notes |
|---|---|---|
| openbao | 0.5.0 | openbao-boshrelease, which ships OpenBao v2.7.2 |
| bpm | 1.4.22 | cloudfoundry/bpm-release |
| bpm | 1.4.41 | cloudfoundry/bpm-release, used instead of 1.4.22 when the `resolute` feature is on |

## Features and Fixes Since v1.2.0

Features

- Holder mode is new and off by default. Setting `seal_holders` and `seal_threshold` has init encrypt each share to a named holder's PGP key, so no plain share ever exists.
- `do unseal` now clears stale partial unseal rounds before it submits keys. Holders can also type their shares in separate runs, each run adds to the round the node holds, and the prompt says how many more keys are needed. A round that falls short is reported as still sealed instead of as a failure. The `safe unseal` path used without BOSH still needs a quorum in one run, and two unseal runs against one node at the same time can undo each other's round, so run them one at a time.
- The kit reads the unseal shares outside the Genesis trace.
- The kit unseals every node that answers, including followers that join the cluster later, and it waits for each node to unseal after its keys are submitted.
- Seal requests bracket IPv6 node addresses.
- The kit keeps safe's current target when it names nodes, and it finds post-deploy nodes through the environment's BOSH.

Fixes

- The kit no longer reads unseal keys from inside the cluster, and it keeps the init shares out of the cluster they unseal.
- The check hook validates the holder parameters and refuses a holder key that is listed twice.
- The kit tells a self-hosted vault apart by its resolved address.
- The kit treats a silent cluster as unknown instead of fresh, and it no longer asks to init a cluster that init already made.
- The kit tells a denied read of the seal copy from a missing copy, and it counts only real shares toward the threshold.
- An empty secret ID list, and safe's exit code 1 for one, are both read as none.
- The mount for secrets is created only in this cluster, and the init probe is removed after it proves a write.
- The kit checks the safe target before it prints the copy command, and the command is printed so that a paste survives.
- The wording of every refusal now says what the deploy would have done and what to do next. MANUAL.md describes the deploy gate, the custody modes, and the sealed-end behavior as the code runs them.
- The package that holds the seal custody helpers is now named `Genesis::Hook::_seal_custody::Openbao`, which is the name a compile generates, so a compile that updates hook versions cannot break its callers.
