# syntax=docker/dockerfile:1
# Workbench (apps/web): Next.js standalone server, non-root. /v1/* is proxied to GOJETA_API_URL.
# Base pinned by digest (node:22-alpine, resolved 2 Jan 2027); bump deliberately.
FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400 AS build
RUN corepack enable
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/web/package.json apps/web/
RUN pnpm install --frozen-lockfile --filter web
COPY apps/web apps/web
# The API address is baked into the rewrite table at build time.
ARG GOJETA_API_URL=http://api:8000
ENV NEXT_TELEMETRY_DISABLED=1 GOJETA_API_URL=${GOJETA_API_URL}
RUN pnpm --filter web build

FROM node:22-alpine@sha256:83d923b3c7447fd998cbada9d918d67f64efc7375a104f4ce681f0e8cd496400
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
# The standalone server needs only node: drop the bundled npm, npx and corepack (and their
# dependencies, which the image scan flags) from the runtime image.
RUN rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
    /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-*
WORKDIR /app
COPY --from=build --chown=10001:10001 /src/apps/web/.next/standalone ./
COPY --from=build --chown=10001:10001 /src/apps/web/.next/static ./apps/web/.next/static
USER 10001:10001
EXPOSE 3000
CMD ["node", "apps/web/server.js"]
