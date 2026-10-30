# ADR-001: Integrate and extend; licence AGPL-3.0

Status: accepted (spec §1), 2026-10-28.

**Decision.** Build only the hub→federation adapter, the ledger-commitment
extension and the deployment glue. Reuse Hydrapool (stratum, PPLNS), P2Poolv2
(sharechain), SRI (SV2 roles), CDK (Cashu) and Bitcoin Core/Knots. Propose the
`hub_ledger_root` extension upstream first; fork only if declined. Licence the
whole project AGPL-3.0-only.

**Consequence for v0.1.** The new code is written against narrow interfaces
(`ChainBackend`, `SidecarLink`, the IPC messages), so the upstream components
can replace the v0.1 stand-ins without touching `hubledger` or the auditor.
