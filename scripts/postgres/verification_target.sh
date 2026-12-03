#!/usr/bin/env bash
# FG-RELEASE-GATE-REPAIR-001: bind the release verification lane to the exact
# PostgreSQL it created, and re-verify that binding before every later step.
#
#   verification_target.sh ready <lifecycle_start_epoch> <state_file>
#   verification_target.sh bind  <state_file>
#   verification_target.sh check <state_file> [--bound]
#   verification_target.sh dsn   <state_file> <user> <password>
#
# Environment: COMPOSE_PROJECT_NAME (a per-run fg-dbverify-<run> project),
# COMPOSE_FILE, POSTGRES_USER, POSTGRES_DB; FG_DBVERIFY_READY_TIMEOUT (s, 90).
#
# Readiness is never inferred from an open port or a localhost address: the
# target is the project's `postgres` service container, identified by id,
# project label and creation time; readiness is pg_isready *inside* that
# container; identity is the database name and the cluster system identifier
# read inside it; the host port is resolved from that container id. `bind`
# stamps the database with the run's project name (a database-level setting
# visible to every new session), so a client connecting over TCP can prove it
# reached this run's database.
set -euo pipefail

cmd="${1:?subcommand required}"
project="${COMPOSE_PROJECT_NAME:?COMPOSE_PROJECT_NAME required}"
pg_user="${POSTGRES_USER:?POSTGRES_USER required}"
pg_db="${POSTGRES_DB:?POSTGRES_DB required}"

refuse() {
  echo "verification_target_refused: $*" >&2
  exit 3
}

[[ "$project" =~ ^fg-dbverify-[a-z0-9][a-z0-9-]*$ ]] ||
  refuse "compose project '$project' is not a per-run fg-dbverify-<run> project"

epoch() { date -u -d "$1" +%s; }

containers() { docker compose ps -a -q postgres; }

in_db() { # superuser, local socket inside the verified container
  docker compose exec -T postgres psql -X -q -A -t -v ON_ERROR_STOP=1 \
    -U "$pg_user" -d "$pg_db" "$@"
}

identity() { # "<database>|<system identifier>"
  in_db -c "SELECT current_database() || '|' || system_identifier FROM pg_control_system()" |
    tr -d '[:space:]'
}

host_port() { # loopback host port published for this container id
  local m
  m="$(docker port "$1" 5432/tcp)"
  [ "$(printf '%s\n' "$m" | grep -c .)" -eq 1 ] || refuse "expected one published port, got: ${m:-none}"
  [[ "$m" =~ ^127\.0\.0\.1:([0-9]+)$ ]] || refuse "published port is not loopback-only: $m"
  echo "${BASH_REMATCH[1]}"
}

owned() { # <cid> <start>: project label and creation time
  [ "$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' "$1")" = "$project" ] ||
    refuse "container $1 does not belong to project '$project'"
  [ "$(docker inspect -f '{{ index .Config.Labels "com.docker.compose.service" }}' "$1")" = "postgres" ] ||
    refuse "container $1 is not the postgres service"
  [ "$(epoch "$(docker inspect -f '{{ .Created }}' "$1")")" -ge "$2" ] ||
    refuse "postgres container predates this verification lifecycle"
}

load() {
  [ -f "$1" ] || refuse "no verified target recorded ($1)"
  # shellcheck disable=SC1090
  . "$1"
  [ "${PROJECT:-}" = "$project" ] || refuse "recorded target belongs to '${PROJECT:-?}', not '$project'"
}

case "$cmd" in
ready)
  started="${2:?lifecycle start epoch required}"
  state="${3:?state file required}"
  case "$started" in '' | *[!0-9]*) refuse "lifecycle start is not an epoch" ;; esac
  deadline=$(($(date +%s) + ${FG_DBVERIFY_READY_TIMEOUT:-90}))
  last="no postgres container in project '$project'"
  while :; do
    ids="$(containers)"
    n="$(printf '%s\n' "$ids" | grep -c . || true)"
    [ "$n" -le 1 ] || refuse "expected exactly one postgres container, found $n"
    if [ "$n" -eq 1 ]; then
      cid="$ids"
      owned "$cid" "$started"
      if [ "$(docker inspect -f '{{ .State.Running }}' "$cid")" != "true" ]; then
        last="postgres container $cid is not running"
      elif ! docker compose exec -T postgres pg_isready -q -h 127.0.0.1 -p 5432 -U "$pg_user" -d "$pg_db" >/dev/null 2>&1; then
        last="postgres in container $cid is not accepting connections"
      else
        id="$(identity)"
        [ "${id%%|*}" = "$pg_db" ] || refuse "unexpected database identity '${id%%|*}' (expected '$pg_db')"
        sysid="${id#*|}"
        [[ "$sysid" =~ ^[0-9]+$ ]] || refuse "no cluster system identifier"
        port="$(host_port "$cid")"
        mkdir -p "$(dirname "$state")"
        printf 'PROJECT=%s\nCID=%s\nSYSID=%s\nPORT=%s\nDB=%s\n' \
          "$project" "$cid" "$sysid" "$port" "$pg_db" >"$state"
        echo "verification target ready (project=$project container=${cid:0:12} database=$pg_db port=$port)"
        exit 0
      fi
    fi
    [ "$(date +%s)" -lt "$deadline" ] ||
      { echo "verification_target_not_ready: $last (after ${FG_DBVERIFY_READY_TIMEOUT:-90}s)" >&2; exit 4; }
    sleep 2
  done
  ;;
check | bind | dsn)
  state="${2:?state file required}"
  load "$state"
  ids="$(containers)"
  [ "$ids" = "$CID" ] || refuse "postgres container replaced or missing (expected ${CID:0:12})"
  [ "$(docker inspect -f '{{ .State.Running }}' "$CID")" = "true" ] || refuse "postgres container ${CID:0:12} is not running"
  owned "$CID" 0
  [ "$(identity)" = "$DB|$SYSID" ] || refuse "database identity changed (expected $DB, cluster $SYSID)"
  [ "$(host_port "$CID")" = "$PORT" ] || refuse "published port changed"
  if [ "$cmd" = bind ]; then
    in_db -v "proj=$project" <<'SQL'
SELECT format('ALTER DATABASE %I SET fg.dbverify_project = %L', current_database(), :'proj') \gexec
SQL
    echo "verification target bound (project=$project)"
    exit 0
  fi
  if [ "${3:-}" = --bound ] || [ "$cmd" = dsn ]; then
    [ "$(in_db -c "SELECT current_setting('fg.dbverify_project', true)" | tr -d '[:space:]')" = "$project" ] ||
      refuse "database is not bound to this verification run"
  fi
  if [ "$cmd" = dsn ]; then
    printf 'postgresql+psycopg://%s:%s@127.0.0.1:%s/%s\n' "${3:?user}" "${4:?password}" "$PORT" "$DB"
  else
    echo "verification target verified (container=${CID:0:12} database=$DB)"
  fi
  ;;
*)
  refuse "unknown subcommand '$cmd'"
  ;;
esac
