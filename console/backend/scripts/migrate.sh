#!/usr/bin/env bash
# Runs Prisma migrations inside a Linux container instead of natively.
#
# Why: this machine has Windows Smart App Control in enforcement mode
# (VerifiedAndReputablePolicyState=1), which blocks Prisma's unsigned
# `schema-engine-windows.exe` with "An Application Control policy has blocked
# this file" — so `npx prisma migrate dev` fails natively with an opaque
# `spawn UNKNOWN`. That policy is a real machine-wide protection and is left
# alone deliberately: the fix belongs in our tooling, not in weakening the
# host's security posture.
#
# Only *migrations* are affected. Runtime queries are unaffected because
# Prisma 7 talks to Postgres through the @prisma/adapter-pg driver adapter
# (pure JS), and `prisma generate` uses the WASM engine — both work natively.
#
# Usage:
#   ./scripts/migrate.sh "add_something"   # create + apply a new migration
#   ./scripts/migrate.sh                   # apply pending migrations only
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# No-op on Linux/WSL; stops Git Bash mangling container-side absolute paths.
export MSYS_NO_PATHCONV=1

MIGRATION_NAME="${1:-}"
# Defaults to the backend's own DATABASE_URL from .env, so this always
# migrates the database the app actually talks to. Containers reach the host's
# Postgres via host.docker.internal, not localhost, so that part is rewritten.
DB_URL="${MIGRATE_DATABASE_URL:-}"
if [ -z "$DB_URL" ] && [ -f .env ]; then
  DB_URL="$(grep -E '^DATABASE_URL=' .env | head -n1 | cut -d= -f2- | tr -d "\"'\r")"
  DB_URL="$(printf '%s' "$DB_URL" | sed -E 's#@(localhost|127\.0\.0\.1)([:/])#@host.docker.internal\2#')"
fi
if [ -z "$DB_URL" ]; then
  echo "no database URL: set MIGRATE_DATABASE_URL or DATABASE_URL in console/backend/.env" >&2
  exit 1
fi

run_in_container() {
  docker run --rm \
    -v "$(pwd):/app" \
    -e DATABASE_URL="$DB_URL" \
    --add-host=host.docker.internal:host-gateway \
    -w //app node:24-slim bash -c "
      cd /tmp && npm init -y >/dev/null 2>&1 && npm i prisma@7.10.0 --silent >/dev/null 2>&1
      cd /app && $1
    "
}

if [ -n "$MIGRATION_NAME" ]; then
  echo "== creating migration '$MIGRATION_NAME' (not applied yet) =="
  # --create-only keeps the container from running generators, which would
  # otherwise overwrite the host's Windows Prisma client with Linux artifacts.
  run_in_container "/tmp/node_modules/.bin/prisma migrate dev --name '$MIGRATION_NAME' --create-only --url '$DB_URL'"
fi

echo "== applying pending migrations =="
run_in_container "/tmp/node_modules/.bin/prisma migrate deploy"

echo "== regenerating client natively (WASM engine, not blocked) =="
npx prisma generate
