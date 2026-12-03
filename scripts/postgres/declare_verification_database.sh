#!/usr/bin/env bash
# FG-RELEASE-GATE-REPAIR-001: declare the release gate's verification database
# disposable, only after proving the current verification lifecycle created it.
#
# Usage: declare_verification_database.sh <lifecycle_start_epoch_seconds>
# Environment: COMPOSE_PROJECT_NAME (must be a dedicated fg-dbverify project),
#              POSTGRES_USER, POSTGRES_DB.
#
# The target is never taken from a connection URL: it is the `postgres` service
# container of the dedicated compose project, reached with `docker compose
# exec`. Inherited FG_DB_URL / DATABASE_URL values cannot redirect it.
set -euo pipefail

started="${1:?lifecycle start epoch required}"
project="${COMPOSE_PROJECT_NAME:?COMPOSE_PROJECT_NAME required}"
pg_user="${POSTGRES_USER:?POSTGRES_USER required}"
pg_db="${POSTGRES_DB:?POSTGRES_DB required}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

refuse() {
  echo "verification_database_declaration_refused: $*" >&2
  exit 3
}

case "$started" in
  '' | *[!0-9]*) refuse "lifecycle start is not an epoch" ;;
esac
[[ "$project" =~ ^fg-dbverify-[a-z0-9][a-z0-9-]*$ ]] ||
  refuse "compose project '$project' is not a per-run fg-dbverify-<run> project"

epoch() { date -u -d "$1" +%s; }

ids="$(docker compose ps -q postgres)"
[ "$(printf '%s\n' "$ids" | grep -c .)" -eq 1 ] ||
  refuse "expected exactly one postgres container in project '$project'"
cid="$ids"

[ "$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' "$cid")" = "$project" ] ||
  refuse "container does not belong to project '$project'"
created="$(epoch "$(docker inspect -f '{{ .Created }}' "$cid")")"
[ "$created" -ge "$started" ] ||
  refuse "postgres container predates this verification lifecycle"

# every volume mounted at the data directory must be this project's and new
vols="$(docker inspect -f '{{ range .Mounts }}{{ if eq .Destination "/var/lib/postgresql/data" }}{{ .Name }}{{ "\n" }}{{ end }}{{ end }}' "$cid" | grep . || true)"
[ "$(printf '%s\n' "$vols" | grep -c .)" -eq 1 ] ||
  refuse "expected exactly one data volume"
[ "$(docker volume inspect -f '{{ index .Labels "com.docker.compose.project" }}' "$vols")" = "$project" ] ||
  refuse "data volume does not belong to project '$project'"
vcreated="$(epoch "$(docker volume inspect -f '{{ .CreatedAt }}' "$vols")")"
[ "$vcreated" -ge "$started" ] ||
  refuse "data volume predates this verification lifecycle"

docker compose exec -T postgres \
  psql -X -q -v ON_ERROR_STOP=1 -U "$pg_user" -d "$pg_db" \
  <"$here/declare_verification_database.sql"

echo "verification database declared disposable (project=$project, database=$pg_db)"
