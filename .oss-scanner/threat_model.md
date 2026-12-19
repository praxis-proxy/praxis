# Praxis core proxy

Praxis accepts traffic from untrusted clients and forwards it to configured
upstreams. Backend responses are also untrusted. The operator controls the
listener configuration, trust roots, upstreams and filter pipelines.
Assess how the core proxy enforces those boundaries across request handling,
upstream selection, TLS verification, policy enforcement and configuration reload.

This enrollment covers the code maintained in `praxis-proxy/praxis`.
The [architecture overview](../docs/architecture/overview.md) describes the
adapters and filter pipeline. Use the project's [severity definitions](../SECURITY.md)
when reporting a finding.

The image contains the default proxy at `/src/target/debug/praxis` and the
dependencies for offline Cargo tests. The scanner opens a root shell. Run proxy
tests as the image's `tester` user, as Praxis rejects startup as root by default.
For example, from `/src` run:

```sh
su -s /bin/sh tester -c 'cargo test --locked -p praxis-proxy-tls --lib'
```
