# FlowSentry Production Runbook

1. Install Docker and the compose plugin.
2. Apply `sysctl.d/99-flowsentry.conf` and configure a high `nofile` limit.
3. Copy `deploy/prod/.env.example` to `deploy/prod/.env` and fill every secret.
4. Copy `deploy/prod/config.prod.example.yaml` to `/etc/flowsentry/config.yaml` and fill every secret/peer.
5. Run `./scripts/deploy-prod.sh`.
6. Keep `mitigate.enabled=false` or `mitigate.dry_run=true` until a full announce/withdraw cycle has been tested against a non-production peer.
7. Only set `mitigate.dry_run=false` after safety limits, infra prefixes, and rollback access are confirmed.

Useful commands:

```bash
./scripts/release-check.sh
./scripts/deploy-prod.sh
SKIP_CHECKS=1 ./scripts/deploy-prod.sh
docker compose -f deploy/prod/docker-compose.prod.yml --env-file deploy/prod/.env logs -f flowsentryd
docker compose -f deploy/prod/docker-compose.prod.yml --env-file deploy/prod/.env ps
```

Troubleshooting:

- If readiness fails for ClickHouse or Postgres, check container health first, then DSNs.
- If exporters are missing, verify UDP source IP preservation. For high packet rates, use host networking for `flowsentryd`.
- If BGP mitigation does not appear, confirm `mitigate.enabled=true`, `dry_run=false`, peer ASN/router ID, and route family negotiation.
- Never expose ClickHouse, Postgres, pprof, or metrics on a public interface.
