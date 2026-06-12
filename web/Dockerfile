FROM oven/bun:1 AS build
WORKDIR /app
ENV CI=1
ENV NUXT_TELEMETRY_DISABLED=1
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile
COPY . .
RUN set -e; \
    bunx nuxt build & pid="$!"; \
    for i in $(seq 1 180); do \
      if [ -f .output/server/index.mjs ]; then \
        sleep 2; \
        kill "$pid" 2>/dev/null || true; \
        wait "$pid" 2>/dev/null || true; \
        exit 0; \
      fi; \
      if ! kill -0 "$pid" 2>/dev/null; then \
        wait "$pid"; \
        exit "$?"; \
      fi; \
      sleep 1; \
    done; \
    kill "$pid" 2>/dev/null || true; \
    exit 1

FROM oven/bun:1
WORKDIR /app
ENV NODE_ENV=production
ENV NUXT_TELEMETRY_DISABLED=1
COPY --from=build /app/.output ./.output
USER bun
EXPOSE 3000
CMD ["bun", ".output/server/index.mjs"]
