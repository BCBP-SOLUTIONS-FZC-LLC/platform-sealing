# Security policy

## Supported versions

| Version | Supported |
|---------|-----------|
| `v0.1.x` (in development, **not tagged**) | Yes: security fixes are released as patch versions |
| `< v0.1.0` | No |

While the module is `v0.x`, only the latest minor is supported. After `v1.0.0`, when a new major line ships, the previous major receives security fixes only for the period the platform team sets (see [VERSIONING.md](./VERSIONING.md)).

## Reporting a vulnerability

**Do not open a public GitHub issue or pull request for security vulnerabilities.**

Report it privately to Platform Security through the organisation's security channel, with the subject line `[platform-sealing] Security vulnerability`.

Include:

- A description of the vulnerability and its potential impact (a forged or altered seal that verifies, a PDF that is accepted but should not be, key or secret exposure, a crash on untrusted input).
- Steps to reproduce or a proof of concept. For a parser issue, send the smallest PDF, token or seal that triggers it. **Do not send real tenant data**, real documents, keys or signatures.
- The version(s) affected and the Go version.
- Any suggested fix, if you have one.

### Response timeline

| Step | Target |
|------|--------|
| Initial acknowledgement | 2 business days |
| Severity assessment and a resolution timeline | 5 business days |
| Patch release (critical or high) | 14 days |
| Public disclosure | After the patch ships and adopters have been told |

A fix that changes how an existing seal is judged (for example a check that would now refuse evidence stored earlier) is a coordinated release: adopters are told what stored evidence is affected before the fix ships.

## Threat model summary (LLD §10)

The library sits between an adopter service, OpenBao transit (key service), an RFC 3161 timestamp authority and an augmentation service that adds revocation evidence to PDFs. The full STRIDE table is in [ARCHITECTURE.md](./ARCHITECTURE.md#threat-model).

- **Keys never enter the process.** Only digests go to OpenBao and the TSA; the record or the PDF never does (SL-INV-5, SL-INV-6).
- **The augmenter is not trusted** (SL-INV-13). The library checks its output itself: the signed revision is byte-identical, the rest is exactly one DSS-only update, and the long-term rules pass offline (LLD §7.5.4). Anything else is refused.
- **Verification fails closed** and makes no network call. A key-service outage is reported as `key_unavailable`, never as tampering.
- **Untrusted input is parsed defensively:** the PDF checker is a strict, bounded, byte-level parser with fuzz coverage (`FuzzOpenPDF`, `FuzzParseToken`); sizes, depths and element counts are limited; parser panics are recovered into errors.
- **Trust anchors are explicit.** The timestamp and sealing bundles are separate; an intermediate never acts as an anchor; DSS certificates never become anchors.
- **The signing certificate is checked.** It must be an end-entity certificate with a signing key usage, chain to the signing bundle, and carry the tenant's transit key.
- **Back-pressure.** Size limits are checked before any call, `SealPDF` has a bulkhead and a deadline, and the certificate-chain cache is bounded.
- **Supply chain:** `govulncheck` is blocking in CI and in the pre-push hook; `digitorus/*` bumps are reviewed (see [CONTRIBUTING.md](./CONTRIBUTING.md)); actions are pinned to commit SHAs; only the dependencies of LLD §3.1 are allowed.

## Trust model and known limitations

This library is a client of services it does not control. It validates what they return; it cannot make them secure.

| Assumption | Implication |
|-----------|-------------|
| OpenBao enforces tenant isolation on transit keys and KV paths | The library passes the tenant it is given. If the service lets one tenant sign with another's key, the seal is valid but wrong; policy in OpenBao, and the adopter authenticating the tenant, are out of this library's reach |
| The adopter authenticates the caller and derives the tenant id | The library trusts the `tenant` argument. A service that takes it from the client lets any client seal as any tenant |
| The Platform PKI issues the tenant's signing leaf only to the tenant's key | The library checks the leaf's key equals the transit key and that the chain reaches the signing bundle; it cannot know a certificate was issued by mistake |
| Trust bundles are the Platform's, and reach the process unmodified | A bundle that lists a wrong root accepts that root's certificates. Distribute bundles through a trusted channel, and keep the roots and intermediates in the right files |
| The timestamp authority's clock and keys are sound | A token is checked against the bundle, policy, nonce and imprint, but not against a second clock beyond the configured skew |
| The augmenter sees the PDF | By design the PDF is sent to the augmenter. Run it inside the trust boundary; its output is re-checked, but its logs and storage are its operator's responsibility |
| Verification is only as old as the archived keys and bundles | Keep every public key version and every retired TSA profile's bundle, or old seals cannot be verified offline |
| ECDSA P-256 with SHA-256 is sufficient | There is no algorithm agility and no B-LTA: a break in either needs a new format version, not a patch |
| `pkg/sealtest` is for tests | It holds private keys by design; never import it in production code |

## Secrets and logging rules (LLD §10.3)

The library logs only through the `platform-gincommon` logger and never creates its own. It never logs signatures, token bytes, OpenBao tokens, digests of record content, PDF bytes, `Attributes` values, or request and response bodies, and no tenant id, key name or digest is a metric label or span attribute. `TestLogs_NoSecrets` runs every flow that exists, successes and failures, with a logger that records messages and fields, and fails if secret material or a record's content appears. What the library does log is small and fixed, such as a retry warning (`transit: retrying an OpenBao call`) with the operation and the attempt number only (delta #36).

## Scope

The following are in scope for vulnerability reports:

- A `Seal`, `Anchor` or PDF that verifies although it was altered, forged or made with a key or certificate outside the rules
- A PDF the checker accepts although it contains more than the signed revision and one DSS-only update (SL-INV-11, SL-INV-13)
- A timestamp token accepted although its imprint, nonce, policy, EKU, chain or time does not hold
- Verification that reports a tamper as an outage, or an outage as a tamper, in a way that lets evidence be discarded or forged
- Exposure of a secret, a signature, a token, PDF content or an `Attributes` value in a log, an error, a label or a span
- A private key or token held in process memory outside `pkg/sealtest`
- Denial of service from untrusted input: a crash, a hang, or unbounded memory or CPU in the PDF, token or JSON parsers, or unbounded growth in the chain cache or the seal queue
- A way to make the library open a network connection outside `internal/adapter/{transit,tsa,augment}`, or follow a redirect

Out of scope: theoretical attacks that require the attacker to already control OpenBao, the Platform PKI, the timestamp authority or a trust bundle; the security of those services themselves; issues in transitive dependencies unrelated to this library's functionality (report them upstream, and tell us if a vulnerable code path is reachable); issues in test tooling under `test/` and `tools/`, or in `pkg/sealtest`.
