# platform-sealing metrics registry

<!-- Generated from internal/obsregistry/registry.go by `make metrics-doc`. Do not edit. -->

platform-sealing's entry in the Platform Observability Registry (LLD §11.2, §11.3). Every metric is Tier 1 and carries `domain`, `service` and `environment` from `gincommon.MetricsConstLabels()`. The `platform_sealing_*` metrics are in the central registry (since platform-gincommon v2.10.0) with status **approved**: governance ratified them (SL-OQ-5; platform-gincommon v2.10.2). gincommon builds them from that entry, so this table must match it, and `make metrics-lint` fails when it does not. `sealing.InitMetrics` returns a `RegistrationWarning` for each only before the service has called `gincommon.ObservabilityMiddlewares`.

| Metric | Type | Status | Labels | Buckets | Meaning |
|---|---|---|---|---|---|
| `platform_sealing_operations_total` | counter | approved | `operation`, `outcome`, `reason` | — | One per public call of platform-sealing, by operation, outcome (success, error) and bounded reason. |
| `platform_sealing_duration_seconds` | histogram | approved | `operation` | `request_duration` | Wall time of one public call of platform-sealing. |
| `platform_sealing_chain_cache_entries` | gauge | approved | — | — | Certificate chains cached by the transit client, one per tenant and key version. |

Shared metrics emitted by the library, from the central registry: `platform_dependency_request_seconds{dependency="openbao"|"tsa"|"augmenter", operation, outcome}` and `platform_library_info{library="platform-sealing", library_version}`. `platform_retry_total` is not emitted: its registry definition covers consumed messages and outbox publishes only (delta #35).

`operation` is one of `record`, `pdf`, `stamp`, `anchor`, `verify`, `verify_pdf`, `verify_anchor`; `outcome` is `success` or `error` (the registry's enum); `reason` is a `sealerr.Reason*` constant, `unknown` for an error outside the library's taxonomy, or empty for `success`. No tenant id, key name, tender id or digest is ever a label.
