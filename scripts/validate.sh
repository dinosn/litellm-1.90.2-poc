#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
CASE="${1:-all}"
if [ -n "${LITELLM_LICENSE_FILE:-}" ]; then
  if [ ! -r "$LITELLM_LICENSE_FILE" ]; then
    printf 'LITELLM_LICENSE_FILE is not readable\n' >&2
    exit 2
  fi
  LITELLM_LICENSE="$(cat "$LITELLM_LICENSE_FILE")"
  export LITELLM_LICENSE
fi
export COMPOSE_PROJECT_NAME=litellm1902poc
export EXPERIMENTAL_UI_LOGIN="${EXPERIMENTAL_UI_LOGIN:-true}"
export ENTERPRISE_LICENSED=false
if [ -n "${LITELLM_LICENSE:-}" ]; then
  export ENTERPRISE_LICENSED=true
  export COMPOSE_FILE="docker-compose.yml:docker-compose.enterprise.yml"
fi
if [ "$CASE" = "ssrf" ] || [ "$CASE" = "deployment_poisoning" ]; then
  export COMPOSE_FILE="docker-compose.yml:docker-compose.client-overrides.yml"
fi
if [ "$CASE" = "salt_key_control" ]; then
  export EXPERIMENTAL_UI_LOGIN=false
fi

cleanup() {
  mkdir -p evidence
  docker compose logs --no-color > evidence/docker-compose-last.log 2>&1 || true
  docker compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf .runtime
}
trap cleanup EXIT

start_lab() {
  docker compose up -d postgres collector idp proxy
}

run_case() {
  local name="$1"
  set +e
  docker compose run --rm -T poc python /opt/poc/poc.py \
    --i-have-authorization --target http://proxy:4000 --case "$name"
  local rc=$?
  set -e
  return "$rc"
}

docker compose pull proxy postgres
docker compose build collector idp poc fixture-init
start_lab
run_case control

status=0
if [ "$CASE" = "all" ]; then
  run_case all || status=$?
  docker compose down -v --remove-orphans
  export COMPOSE_FILE="docker-compose.yml:docker-compose.client-overrides.yml"
  start_lab
  run_case control || status=$?
  run_case ssrf || status=$?
  run_case deployment_poisoning || status=$?
  docker compose down -v --remove-orphans
  export COMPOSE_FILE="docker-compose.yml"
  export EXPERIMENTAL_UI_LOGIN=false
  start_lab
  run_case control || status=$?
  run_case salt_key_control || status=$?
else
  run_case "$CASE" || status=$?
fi

printf '\nValidation exit=%s (0=requested checks passed; non-zero=one or more failed/not reproduced)\n' "$status"
exit "$status"
