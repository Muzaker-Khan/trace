# TRACE console and backend in one image. The backend serves the built
# console itself, so there is one origin, one port and no cross-origin rule.
#
#   docker build --pull -t trace-console:1.0 standalone
#   docker run -d --name trace-console -p 127.0.0.1:4100:4100 \
#     --read-only --cap-drop ALL --security-opt no-new-privileges:true \
#     -e DATABASE_URL=postgresql://trace:...@db:5432/trace \
#     -e TRACE_CONTROL_TOKEN=... \
#     trace-console:1.0
#
# Put a TLS reverse proxy in front before exposing it beyond this host, and
# set TRACE_TRUST_PROXY so the audit trail records the real client address.
# Database migrations: backend/scripts/migrate.sh (run before first start and
# after an upgrade). First administrator, once:
#   docker exec trace-console node --experimental-strip-types prisma/seed.ts

FROM node:24-slim AS console
WORKDIR /src/frontend
COPY frontend/package.json frontend/package-lock.json frontend/.npmrc ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM node:24-slim AS backend
WORKDIR /srv/backend
COPY backend/package.json backend/package-lock.json backend/.npmrc ./
RUN npm ci
COPY backend/prisma ./prisma
COPY backend/prisma.config.ts ./
# Generating the client reads the config but never connects.
# @prisma/client names TypeScript as a peer, so npm keeps the compiler (a
# large native binary) even after pruning. Nothing runs it in production:
# Node strips the types itself.
RUN DATABASE_URL=postgresql://build:build@localhost:5432/build npx prisma generate \
    && npm prune --omit=dev \
    && rm -rf node_modules/typescript node_modules/@typescript

FROM node:24-slim
# The running service installs nothing, so the package managers that come
# with the base image are removed, and with them their own dependencies and
# those dependencies' advisories. OS packages are brought up to date, since a
# base image is only as fresh as its last rebuild.
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* \
    && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /opt/yarn-* \
       /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg
ENV NODE_ENV=production \
    PORT=4100 \
    TRACE_HOST=0.0.0.0 \
    TRACE_STATIC_DIR=/srv/console
WORKDIR /srv/backend
COPY --from=backend /srv/backend/node_modules ./node_modules
COPY backend/package.json backend/prisma.config.ts ./
COPY backend/prisma ./prisma
COPY backend/src ./src
COPY --from=console /src/frontend/dist /srv/console

# The image's built-in unprivileged user. Nothing is written at run time, so
# the container also works with a read-only root filesystem.
USER node
EXPOSE 4100
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s \
  CMD node -e "fetch('http://127.0.0.1:4100/readyz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"
CMD ["node", "--experimental-strip-types", "src/index.ts"]
