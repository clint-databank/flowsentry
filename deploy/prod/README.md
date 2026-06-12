# FlowSentry Production Runbook

1. Install Docker and the compose plugin.
2. Point the production DNS `A` or `AAAA` record at this host and open TCP `80`, TCP `443`, UDP `443`, and the flow collector ports you intend to use.
3. Apply `sysctl.d/99-flowsentry.conf` and configure a high `nofile` limit.
4. Copy `deploy/prod/.env.example` to `deploy/prod/.env` and fill every secret.
5. Copy `deploy/prod/config.prod.example.yaml` to `/etc/flowsentry/config.yaml` and fill every secret/peer.
6. Run `./scripts/deploy-prod.sh`.
7. Keep `mitigate.enabled=false` or `mitigate.dry_run=true` until a full announce/withdraw cycle has been tested against a non-production peer.
8. Only set `mitigate.dry_run=false` after safety limits, infra prefixes, and rollback access are confirmed.

The production compose stack uses Caddy for automatic Let's Encrypt certificates. Caddy routes `/api/v1/*` to the host-networked Go API on `127.0.0.1:8080` through Docker's `host.docker.internal` gateway and routes everything else to the Nuxt web container.

Useful commands:

```bash
./scripts/release-check.sh
./scripts/deploy-prod.sh
SKIP_CHECKS=1 ./scripts/deploy-prod.sh
docker compose -f deploy/prod/docker-compose.prod.yml --env-file deploy/prod/.env logs -f flowsentryd
docker compose -f deploy/prod/docker-compose.prod.yml --env-file deploy/prod/.env logs -f caddy
docker compose -f deploy/prod/docker-compose.prod.yml --env-file deploy/prod/.env ps
```

Troubleshooting:

- If readiness fails for ClickHouse or Postgres, check container health first, then DSNs.
- If Caddy cannot issue a certificate, verify DNS points to this host and ports `80` and `443` are reachable from the internet.
- If exporters are missing, verify UDP source IP preservation. For high packet rates, use host networking for `flowsentryd`.
- If BGP mitigation does not appear, confirm `mitigate.enabled=true`, `dry_run=false`, peer ASN/router ID, and route family negotiation.
- Never expose ClickHouse, Postgres, pprof, or metrics on a public interface.
