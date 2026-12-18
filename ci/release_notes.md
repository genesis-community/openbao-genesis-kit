<!--- Release Notes for v2.0.1 -- Do not move --->
# OpenBao Genesis Kit v2.0.1

This is a patch release. It moves the kit to openbao-boshrelease 0.5.1, which ships OpenBao v2.7.4, a security release, so we recommend that every environment upgrade. The kit's hooks, parameters, and the Genesis minimum are the same as in v2.0.0, and an environment upgrades without edits.

## BOSH Releases

| Release | Version | Notes |
|---|---|---|
| openbao | 0.5.1 | openbao-boshrelease, which ships OpenBao v2.7.4 |
| bpm | 1.4.22 | cloudfoundry/bpm-release |
| bpm | 1.4.41 | cloudfoundry/bpm-release, used instead of 1.4.22 when the `resolute` feature is on |

The release has no new job properties. The job's properties have not changed since openbao-boshrelease 0.4.1.

## What Changed in OpenBao

OpenBao v2.7.4 fixes advisories in several areas.

- Parameter and path canonicalization now covers `allowed_parameters`, `denied_parameters`, and policy paths, so policy names can no longer traverse paths (GHSA-6746-jjxj-w8mv). Operations other than LIST and SCAN no longer end in a slash, and LIST and SCAN always do.
- Merging policies that give the same path different or removed Control Groups now returns an error (GHSA-w9fh-5cq3-gq56).
- Rotating a namespace root key can no longer overwrite the root namespace's Shamir key encryption key, which could have denied service to the whole cluster (GHSA-xjrm-7q3h-qvj3).
- The MySQL database plugin rejects `allowAllFiles` in the connection string (GHSA-g232-fw5f-824v).
- The `sys/pprof/goroutine` endpoint forbids `debug=2` (GHSA-cqgp-rm3g-rc9g).
- The UI validates OIDC redirects on error paths (GHSA-p9wc-mwjq-cj66).

The release also carries everything in OpenBao v2.7.3, which the previous kit release did not include.

- Entity and group aliases on newly created auth mounts are now case-sensitive by default. The `case_sensitive_alias` mount option sets this per mount (GHSA-fgmw-h9wp-wc7g).
- A request forwarded from a standby now honors forwarded client certificate headers, `disable_unauthed_rekey_endpoints`, `disable_unauthed_generate_root_endpoints`, and the request size and duration limits on the active node (GHSA-h8fh-pmch-cjww).
- Raft snapshot save and restore follow a redirect to the active node correctly, and a restore on a standby is rejected right away.

Bug fixes in these two upstream releases include a file audit device that recovers after a write failure, standby nodes that find the leader again after a cache miss, child namespaces that unseal correctly, and a `generate-root` that no longer panics on an expired PGP key.

## Upgrade Notes

If a policy you manage merges Control Groups for one path, or relies on a policy path that only worked because it was not canonicalized, check that policy after the upgrade. We have not tested the doomsday policy that post-deploy creates against OpenBao v2.7.4 on a live cluster, so check that doomsday can still read after the first deploy.

A Shamir cluster restarts sealed when BOSH replaces its nodes, so run `genesis <env> do unseal` after the deploy when Genesis does not unseal them itself.
