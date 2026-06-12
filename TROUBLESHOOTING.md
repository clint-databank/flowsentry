# FlowSentry Build Troubleshooting

## Verified in this workspace

Using a temporary user-space Go toolchain in `/tmp/go`:

```sh
/tmp/bin/golangci-lint run
/tmp/go/bin/go build ./...
/tmp/go/bin/go test ./...
```

All three pass.

The daemon also starts with:

```sh
/tmp/go/bin/go run ./cmd/flowsentryd --config config.yaml
```

Verified endpoints:

```sh
curl http://127.0.0.1:8080/api/v1/system/health
curl http://127.0.0.1:9090/healthz
```

`/readyz` returns `503` until ClickHouse and Postgres are running.

## Host blockers found

- `make` is not installed, so Makefile targets cannot be executed directly.
- System `go` is not installed; a temporary Go toolchain was used for verification.
- `bun`, `node`, and `npm` are not installed, so the Nuxt app cannot be typechecked or built here.
- Docker is installed, but this user cannot access `/var/run/docker.sock`, so Compose cannot start dev services.
- `git` is not installed, per your note that you will initialize git after the build works in dev.

## Fixes to run locally

Install host tools:

```sh
sudo apt-get update
sudo apt-get install -y build-essential make git
```

Install Go 1.23+ and Bun 1.1+.

Allow Docker access:

```sh
sudo usermod -aG docker "$USER"
newgrp docker
docker run --rm hello-world
```

Then verify:

```sh
cd /home/blahrus/dev/flowdaddy/flowsentry
make deps
make migrate-up
make seed
make check
make dev
```

If `make deps` fails on `gobgp-peer`, inspect:

```sh
docker compose -f deploy/dev/docker-compose.dev.yml logs gobgp-peer
```

If migrations fail, confirm both DSNs and container health:

```sh
docker compose -f deploy/dev/docker-compose.dev.yml ps
```

If the frontend build fails, regenerate/install from inside `web/`:

```sh
bun install
bun run generate:api
bun run typecheck
bun run build
```
