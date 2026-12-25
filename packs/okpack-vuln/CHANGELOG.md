# Changelog

## 0.1.21 — 2026-12-25

- Require OKEngine v0.16.5 (Hermes v1.0.7). Align the pack and catalog release bindings with
  the qualified engine release.

Migration impact: Requires engine upgrade to v0.16.5; no stored-page migration.

## 0.1.20 — 2026-12-23

- Require OKEngine v0.16.4 (Hermes v1.0.7). Align the pack and catalog release bindings with
  the qualified engine release.

Migration impact: Requires engine upgrade to v0.16.4; no stored-page migration.

## 0.1.19 — 2026-12-22

- Require OKEngine v0.16.3 (Hermes v1.0.7). Align the pack and catalog release bindings with
  the qualified engine release.

Migration impact: Requires engine upgrade to v0.16.3; no stored-page migration.

## 0.1.18 — 2026-12-21

- Require OKEngine v0.16.2 (Hermes v1.0.7). Align the pack and catalog release bindings with
  the qualified engine release.

Migration impact: Requires engine upgrade to v0.16.2; no stored-page migration.

## 0.1.17 — 2026-12-20

- Require OKEngine v0.16.1 and move the Hermes pin to v1.0.7. Align the pack and
  catalog release bindings with the qualified engine release.

Migration impact: Requires engine upgrade to v0.16.1 (Hermes v1.0.7); no stored-page migration.

## 0.1.16 — 2026-12-19

- Require OKEngine v0.15.33 and retain the existing Hermes pin. Align the pack and
  catalog release bindings with the qualified engine release.

Migration impact: Requires engine upgrade to v0.15.33; no stored-page migration.

## 0.1.15 — 2026-11-07

- Require OKEngine v0.15.22 and retain the existing Hermes pin. Align the pack and
  catalog release bindings with the merged engine used for qualification.

Migration impact: Requires engine upgrade to v0.15.22; no stored-page migration.

## 0.1.14 — 2026-10-25

- Require OKEngine v0.15.21 and retain the existing Hermes pin. Align the pack and
  catalog release bindings with the merged engine used for qualification.

Migration impact: Requires engine upgrade to v0.15.21; no stored-page migration.

## 0.1.13 — 2026-10-18

- Require OKEngine v0.15.18 and retain the existing Hermes pin. Align the pack and
  catalog release bindings with the merged engine used for qualification.

Migration impact: Requires engine upgrade to v0.15.18; no stored-page migration.

## 0.1.12 — 2026-10-03

- Require OKEngine v0.15.3 and retain the existing Hermes pin. Align the pack and
  catalog release bindings with the merged engine used for qualification.

Migration impact: Requires engine upgrade to v0.15.3; no stored-page migration.

## 0.1.11 — 2026-10-01

- Require OKEngine v0.15.2 and Hermes v0.21.3 (`v2026.9.14`).

Migration impact: none — runtime compatibility release only.

## 0.1.10 — 2026-09-29

- Require OKEngine v0.15.0 and Hermes v0.21.3 (`v2026.9.14`).

Migration impact: none — runtime compatibility release only.

## 0.1.9 — 2026-09-28

- Require OKEngine v0.14.9 and Hermes v0.21.3 (`v2026.9.14`).

Migration impact: none — runtime compatibility release only.

## 0.1.8 — 2026-09-27

- concept-backfill now tells the model to finish with the receipt its selector prints and the
  runner verifies (okpacks-library#108). It never mentioned the receipt, so a run could not
  complete its per-item contract. The prompt adds the measured action directive and ends with the
  exact-receipt instruction the other receipt lanes carry: copy the selector's fenced
  `okengine-receipt` unchanged, account for every selected concept slug once, set each accepted
  write path, and leave `sha256` null for runner readback. The writer tool is unchanged
  (`converge_concept`).
- page-quality-enrich gains the same action directive and finishes with the selector's
  `okengine-receipt`, disposing every selected item exactly once, matching the wording the other
  packs already carry.

Migration impact: none — prompt text only. Deployments pick the prompts up on `framework pull
--update` + reconcile.

## 0.1.7 — 2026-09-27

- Declare `reshard_by: day` on `cves`, a supported directive (0.1.3 removed an unsupported
  `reshard_by: year`). Live CTI vaults already day-bucket this namespace, so without it the
  reshelve drain would pull those pages back to `YYYY/MM/` and re-create the oversized month folders
  day-sharding exists to prevent (okengine#896, okengine#915).

Migration impact: none on a vault that already day-buckets `cves`. On a vault that does not, new
pages land in `YYYY/MM/DD/`; existing pages stay where they are.

## 0.1.6 — 2026-09-27

- concept-backfill and source-quality-backfill now name the writer tool OKEngine actually grants
  each lane (okengine#664). concept-backfill told the model to call `create_entity` and
  source-quality-backfill to call `update_entity`, so every instructed write was refused and
  neither lane could write on a deployment of this pack. concept-backfill now writes through
  `converge_concept`. source-quality-backfill scores through `score_source` (reliability and
  credibility only, no body) and finishes with the selector's receipt. This is the wording the
  ai-research deployment runs and was verified against the live write server (okpacks-library#106).

Migration impact: none for stored pages. Deployments pick the prompts up on `framework pull
--update` + reconcile.

## 0.1.5 — 2026-09-27

- Require OKEngine v0.14.8 and Hermes v0.21.3 (`v2026.9.14`).

Migration impact: none — runtime compatibility release only.

## 0.1.4 — 2026-09-26

- Require OKEngine v0.14.7 and Hermes v0.21.3 (`v2026.9.14`).

Migration impact: none — runtime compatibility release only.

## 0.1.3 — 2026-09-19

- Require OKEngine v0.14.5 and Hermes v0.21.3 (`v2026.9.14`).
- Remove the unsupported `reshard_by: year` directive; `by-date` continues to
  place CVEs at the same canonical `YYYY/MM` paths.

Migration impact: none — canonical paths are unchanged.

## 0.1.2 — 2026-09-17

- Require OKEngine v0.14.4 and Hermes v0.21.3 (`v2026.9.14`).

Migration impact: none — runtime compatibility release only.

## 0.1.1 — 2026-07-19

- VEX/asset-assessment field_enums (`applicability`/`asset_exposure`/`business_criticality`) added standalone (deliberately `compose_exempt` — asset posture is not shared threat-intel).
- `exploitation_status` gained `unknown`; `severity`/`exploitation_status` now compose strictly.
- This baseline establishes the okpacks#29 versioning convention (VERSIONING.md): it versions schema-contract changes that accumulated after the previous `version:` was set.

Migration impact: none — additive/compatible only.
