# Security Examples

Security filters block threats, enforce access control, and validate requests
before they reach upstream services.

## When to Use

- Block requests containing forbidden patterns (prompt injection, PII)
- Enforce CORS policies for browser clients
- Validate request structure and reject malformed payloads
- Authenticate and authorize requests
- Apply per-model guardrails to AI inference endpoints
- Restrict which destinations `HTTP_PROXY` and `HTTPS_PROXY` clients can reach
  through a forward proxy (requires the `forward-proxy` build feature)
- Give each request path one spelling before routing and filtering
  (requires the `path-normalization` build feature and
  `path_normalization: canonical` on the listener; the default `none`
  changes nothing). A rule on `/admin` then also covers `//admin`,
  `/./admin` and escaped unreserved characters such as `/%61dmin`. Escaped
  separators (`%2F`, `%5C`) are not decoded: they get 400, or stay distinct
  from `/` under `escaped_slashes: keep`. Case is kept, and `CONNECT` and
  absolute-form requests on a forward proxy keep their path as received; see
  the [path-gating limits].

## Key Filters

**Guardrails**: inspects request headers and bodies for forbidden content,
with regex matching, size limits, and conditional execution (for example,
per-model gating).

**CORS**: cross-origin resource sharing with configurable origins, methods,
headers, and credentials.

**Policy**: authorization through the Praxis Policy Engine (PPE), based on
identity, resource attributes, and environment.

**Forward proxy**: a listener's `forward_proxy` block accepts CONNECT tunnels
and absolute-form requests, gated by a destination allowlist, by `ip_acl`/`policy` filters on the client,
or both. An enabled block with neither is rejected at load. That check is for
the presence of a control, not its strictness: an `ip_acl` with no entries
admits every client, so keep its `allow` list narrow.
A destination rule can also list one IP address and port, such as a service
on the proxy's own host; see
[forward-proxy-local-service.yaml](forward-proxy-local-service.yaml).

The category also holds `basic_auth`, `csrf`, `ip_acl`, `credential_injection`,
`forwarded_headers`, and `peer_identity_trust`.

## Best Practices

- Promote body metadata to reserved headers (`x-praxis-*`) so clients cannot
  spoof it.
- Set `insecure_options.skip_pipeline_checks.conditional_security` when you
  skip security filters for some requests on purpose.
- Read upstream credentials from the environment (`credential_injection` with
  `env_var`) rather than committing them as `value:`; see
  [credential-injection-env-vars.yaml](credential-injection-env-vars.yaml).

## Related Documentation

- [Security Hardening](../../../docs/operating/security-hardening.md)
- [Guardrails Filter](../../../docs/filters/http/security/guardrails.md)
- [Policy Integration](../../../docs/filters/http/security/policy.md)

[path-gating limits]: ../../../docs/operating/security-hardening.md#network-controls
