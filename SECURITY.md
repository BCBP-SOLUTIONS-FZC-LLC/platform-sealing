# Security

## Reporting a vulnerability

Report it privately to Platform Security through the organisation's security channel, not in a public issue or pull request. Include the affected version, the input that triggers it and, for a parser issue, the smallest PDF, token or seal that does. Do not send real tenant data.

## Threat model summary (LLD §10)

The library sits between an adopter service, OpenBao transit (key service), an RFC 3161 timestamp authority and an augmentation service that adds revocation evidence to PDFs.

- **Keys never enter the process.** Only digests go to OpenBao and the TSA; the record or the PDF never does (SL-INV-5, SL-INV-6).
- **The augmenter is not trusted** (SL-INV-13). The library checks its output itself: the signed revision is byte-identical, the rest is exactly one DSS-only update, and the long-term rules pass offline (LLD §7.5.4). Anything else is refused.
- **Verification fails closed** and makes no network call. A key-service outage is reported as `key_unavailable`, never as tampering.
- **Untrusted input is parsed defensively:** the PDF checker is a strict, bounded, byte-level parser with fuzz coverage (`FuzzOpenPDF`, `FuzzParseToken`); sizes, depths and element counts are limited; parser panics are recovered into errors.
- **Trust anchors are explicit.** The timestamp and sealing bundles are separate; an intermediate never acts as an anchor; DSS certificates never become anchors.
- **Supply chain:** `govulncheck` is blocking; `digitorus/*` bumps are reviewed (see `CONTRIBUTING.md`).

## Secrets and logging rules (LLD §10.3)

The library logs only through the `platform-gincommon` logger and never creates its own. It never logs signatures, token bytes, OpenBao tokens, digests of record content, PDF bytes, `Attributes` values, or request and response bodies, and no tenant id, key name or digest is a metric label or span attribute. `TestLogs_NoSecrets` runs every flow that exists, successes and failures, with a logger that records messages and fields, and fails if secret material or a record's content appears. The library does not log anything yet; the test guards the day it does (delta #36).
