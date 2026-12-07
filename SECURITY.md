# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately. Do **not** open a public
GitHub issue.

**Primary channel:** Use GitHub's private vulnerability reporting at
https://github.com/hashbridge-project/hashbridge-pool/security/advisories/new

**Fallback channel:** If you cannot use GitHub's reporting feature, email the
maintainers at `dev@hashbridge.io`.

Please include, where possible:

- A description of the vulnerability and its impact.
- Steps to reproduce, or a proof of concept.
- Affected versions or commit hashes.
- Any suggested mitigations or fixes.

## Scope

This policy covers the HashBridge Pool hub, auditor, ledger, and Stratum/SV2
components:

- `hubledger` cryptographic receipt, snapshot, and accounting math.
- `hb-hub` Stratum V1/V2 ingress, ledger engine, SQLite persistence, and wallet
  (Bitcoin Core / BDK / PSBT / Mode B eHash).
- `auditor` verification rules (Rules 1-12) and cross-implementation vectors.
- `fed-sidecar` and `sv2-link` protocol handling.
- Operator scripts (`scripts/hub-up.sh`, `scripts/join.sh`) and container setup.

HashBridge Pool has not yet shipped a mainnet release handling real funds
(`HB_ALLOW_MAINNET=1` is required to enable mainnet). However, vulnerabilities
should still be reported privately: operators run hubs on public Testnet4 and
signet networks today.
