#!/usr/bin/env bash
set -euo pipefail

if [[ ! -f .env ]]; then
  echo "Create .env from .env.example and set the database credentials first." >&2
  exit 2
fi

AIVA_PG_PORT="${AIVA_INTEGRATION_PG_PORT:-55432}" docker compose -f docker/docker-compose.yml --profile integration \
  up --build --abort-on-container-exit --exit-code-from integration-runner integration-runner
