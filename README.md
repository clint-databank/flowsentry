# FlowSentry

FlowSentry is a self-hosted NetFlow/jFlow/IPFIX/sFlow collector with SNMP enrichment, anomaly detection, and mitigation workflows.

The canonical build specification is [BUILD-SPEC.md](BUILD-SPEC.md).

## Development

```sh
make deps
make migrate-up
make seed
make dev
```

Backend API defaults to `:8080`; internal health, readiness, and metrics endpoints default to `127.0.0.1:9090`.

```sh
curl http://127.0.0.1:9090/healthz
curl http://127.0.0.1:9090/readyz
```

## Tooling

The phase gates require:

- Go 1.23+
- Docker with the compose plugin
- golang-migrate
- golangci-lint
- air
- Bun 1.1+

This repository intentionally keeps mitigation disabled and dry-run enabled by default.
