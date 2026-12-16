#!/usr/bin/env bash
# FG-CI-RUNNER-APT-RESILIENCE-001: install Ubuntu packages on GitHub-hosted
# runners without trusting whatever package sources the image happens to ship.
#
# Usage: ensure_apt_packages.sh <package>...
#
# 1. Refuses anything other than a supported Ubuntu release and architecture.
# 2. Refreshes the package index (bounded retries) and checks that every
#    requested package has an installation candidate.
# 3. Only when a package has no candidate AND no enabled official Ubuntu
#    archive entry for this release provides the needed components, adds one
#    deb822 source for the official archive, signed by the Ubuntu archive
#    keyring that is already installed. Existing source files are never
#    edited or removed.
# 4. Installs the packages (bounded retries), or fails closed with diagnostics.
#
# FG-CI-RUNNER-APT-SOURCE-SCOPE-001: every apt-get update / install and
# apt-cache query runs against a private, generated source set that holds only
# verified official Ubuntu entries (signed by the Ubuntu archive keyring, or
# unsigned-by entries for a recognised official archive URI). Image-shipped
# third-party sources (e.g. packages.microsoft.com) are left untouched on disk
# but cannot fail the run; a failure of the official sources still fails it.
# Accepted limit: only regular files are read (find -type f), so a symlinked
# source file is excluded from the scope (fail closed, never widened).
#
# Never disables signature checking: no trusted=yes, no allow-insecure, no
# unauthenticated packages, no imported keys, no downloaded install scripts.
#
# Path and command overrides (FG_APT_*) exist only for synthetic tests.
set -euo pipefail

OS_RELEASE="${FG_APT_OS_RELEASE:-/etc/os-release}"
SOURCES_DIR="${FG_APT_SOURCES_DIR:-/etc/apt/sources.list.d}"
SOURCES_LIST="${FG_APT_SOURCES_LIST:-/etc/apt/sources.list}"
UBUNTU_KEYRING="/usr/share/keyrings/ubuntu-archive-keyring.gpg"
KEYRING="${FG_APT_KEYRING:-$UBUNTU_KEYRING}"
APT_GET="${FG_APT_GET:-sudo apt-get}"
APT_CACHE="${FG_APT_CACHE:-apt-cache}"
DPKG="${FG_APT_DPKG:-dpkg}"
WRITE="${FG_APT_WRITE:-sudo tee}"
RETRY_MAX="${FG_APT_RETRY_MAX:-3}"
RETRY_DELAY="${FG_APT_RETRY_DELAY:-5}"
TIMEOUT="${FG_APT_TIMEOUT:-120}"

# Supported runner releases. Add a codename only after verifying it.
SUPPORTED_CODENAMES="noble resolute"
COMPONENTS="main universe"
FG_SOURCE_NAME="fg-ubuntu-archive.sources"

die() {
  echo "❌ ensure_apt_packages: $*" >&2
  exit 1
}

[ "$#" -ge 1 ] || die "no packages requested"
for p in "$@"; do
  [[ "$p" =~ ^[a-z0-9][a-z0-9.+-]*$ ]] || die "invalid package name: $p"
done

retry() {
  local n=0 delay="$RETRY_DELAY"
  until timeout "$TIMEOUT" "$@"; do
    n=$((n + 1))
    if [ "$n" -ge "$RETRY_MAX" ]; then
      echo "❌ command failed after ${n} attempts: $*" >&2
      return 1
    fi
    echo "⚠️ command failed: $* (retry ${n}/${RETRY_MAX} in ${delay}s)" >&2
    sleep "$delay"
    delay=$((delay * 2))
  done
}

# --- release and architecture -------------------------------------------
[ -r "$OS_RELEASE" ] || die "cannot read $OS_RELEASE"
os_id="$(. "$OS_RELEASE" && echo "${ID:-}")"
codename="$(. "$OS_RELEASE" && echo "${VERSION_CODENAME:-}")"
[ "$os_id" = "ubuntu" ] || die "unsupported distribution '${os_id}' (Ubuntu only)"
case " $SUPPORTED_CODENAMES " in
  *" $codename "*) ;;
  *) die "unsupported Ubuntu release '${codename}' (supported: ${SUPPORTED_CODENAMES})" ;;
esac

arch="$($DPKG --print-architecture)"
case "$arch" in
  amd64)
    archive_uri="http://archive.ubuntu.com/ubuntu"
    security_uri="http://security.ubuntu.com/ubuntu"
    # Archives recognised as already-configured official sources (the Azure
    # mirror is what GitHub-hosted images ship by default).
    known_uris="${archive_uri} http://azure.archive.ubuntu.com/ubuntu https://archive.ubuntu.com/ubuntu"
    official_uris="${known_uris} ${security_uri} https://security.ubuntu.com/ubuntu"
    ;;
  arm64)
    archive_uri="http://ports.ubuntu.com/ubuntu-ports"
    security_uri="http://ports.ubuntu.com/ubuntu-ports"
    known_uris="${archive_uri} https://ports.ubuntu.com/ubuntu-ports"
    official_uris="${known_uris}"
    ;;
  *) die "unsupported architecture '${arch}' (amd64, arm64)" ;;
esac
echo "ensure_apt_packages: ubuntu ${codename} ${arch}; packages: $*"

# --- scoped source set ---------------------------------------------------
# apt reads sources only from SCOPE_DIR: an empty sources.list plus filtered
# copies of the verified official entries. Image files are only read.
SCOPE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fg-apt-scope.XXXXXX")"
trap 'rm -rf "$SCOPE_DIR"' EXIT
chmod 0755 "$SCOPE_DIR"
APT_SCOPE=(
  -o "Dir::Etc::sourcelist=${SCOPE_DIR}/sources.list"
  -o "Dir::Etc::sourceparts=${SCOPE_DIR}/parts"
  -o "APT::Get::List-Cleanup=0"
)

# Print only the verified official entries of one source file: deb822 stanzas
# or one-line entries whose single Signed-By value is the Ubuntu archive
# keyring, or which have no Signed-By and use only recognised official archive
# URIs (apt then verifies them against its configured trusted keys). Entries
# with signature-relaxing options, embedded (multi-line) keys, multiple
# Signed-By values or malformed fields are dropped.
official_entries() {
  local f="$1" fmt=list
  case "$f" in *.sources) fmt=deb822 ;; esac
  awk -v fmt="$fmt" -v uris="$official_uris" -v k1="$KEYRING" -v k2="$UBUNTU_KEYRING" '
    function norm(x) { sub(/\/$/, "", x); return x }
    function reset() { nlines = 0; nuri = 0; n_sb = 0; sb_ok = 0; all_known = 1; reject = 0; field = "" }
    function check_uris(from,   i) { for (i = from; i <= NF; i++) { nuri++; if (!(norm($i) in known)) all_known = 0 } }
    function flush(   i) {
      if (nlines && nuri && !reject && ((n_sb == 1 && sb_ok) || (n_sb == 0 && all_known))) {
        if (printed) print ""
        for (i = 1; i <= nlines; i++) print lines[i]
        printed = 1
      }
      reset()
    }
    BEGIN {
      nu = split(uris, u, " "); for (i = 1; i <= nu; i++) known[u[i]] = 1
      keys[k1] = 1; keys[k2] = 1
      relax = "^(trusted|allow-(insecure|weak|downgrade-to-insecure))$"
      reset()
    }
    # Tolerate CRLF files and trailing whitespace (accepted by apt).
    { sub(/\r$/, "") }
    fmt == "deb822" && /^[ \t]*$/ { flush(); next }
    fmt == "deb822" && /^[ \t]*#/ { next }
    fmt == "deb822" && /^[ \t]/ {
      # Continuation line: belongs to the previous field.
      lines[++nlines] = $0
      if (field == "uris") check_uris(1)
      else if (field == "signed-by" || field == "") reject = 1
      next
    }
    fmt == "deb822" {
      lines[++nlines] = $0
      if (!match($0, /^[^:]+:/)) { reject = 1; field = ""; next }
      field = tolower(substr($0, 1, RLENGTH - 1)); gsub(/[ \t]/, "", field)
      rest = substr($0, RLENGTH + 1); sub(/[ \t]+$/, "", rest); nv = split(rest, v, /[ \t]+/); if (nv && v[1] == "") { for (i = 1; i < nv; i++) v[i] = v[i + 1]; nv-- }
      if (field ~ relax) reject = 1
      if (field == "uris") for (i = 1; i <= nv; i++) { nuri++; if (!(norm(v[i]) in known)) all_known = 0 }
      if (field == "signed-by") { n_sb++; sb_ok = (nv == 1 && (v[1] in keys)) }
      next
    }
    /^[ \t]*deb(-src)?[ \t]/ {
      line = $0; opts = ""
      if (match(line, /\[[^]]*\]/)) { opts = substr(line, RSTART + 1, RLENGTH - 2); sub(/\[[^]]*\]/, "", line) }
      n = split(line, w, /[ \t]+/); if (w[1] == "") { for (i = 1; i < n; i++) w[i] = w[i + 1]; n-- }
      sb = 0; ok = 0; bad = 0; no = split(opts, o, /[ \t]+/)
      for (i = 1; i <= no; i++) {
        if (o[i] == "") continue
        k = tolower(o[i]); sub(/[+-]?=.*/, "", k)
        if (k ~ relax) bad = 1
        if (k == "signed-by") { sb++; val = o[i]; sub(/^[^=]*=/, "", val); ok = (val !~ /,/ && (val in keys)) }
      }
      if (!bad && ((sb == 1 && ok) || (sb == 0 && (norm(w[2]) in known)))) print $0
    }
    END { if (fmt == "deb822") flush() }
  ' "$f"
}

build_scope() {
  local f i=0 entries kept="" skipped=""
  rm -rf "${SCOPE_DIR}/parts"
  mkdir -m 0755 "${SCOPE_DIR}/parts"
  : >"${SCOPE_DIR}/sources.list"
  while read -r f; do
    [ -n "$f" ] || continue
    i=$((i + 1))
    entries="$(official_entries "$f")"
    if [ -n "$entries" ]; then
      case "$f" in
        *.sources) printf '%s\n' "$entries" >"${SCOPE_DIR}/parts/$(printf '%02d' "$i")-fg-scope.sources" ;;
        *) printf '%s\n' "$entries" >"${SCOPE_DIR}/parts/$(printf '%02d' "$i")-fg-scope.list" ;;
      esac
      kept="${kept} ${f}"
    else
      skipped="${skipped} ${f}"
    fi
  done < <(source_files)
  chmod 0644 "${SCOPE_DIR}"/parts/* "${SCOPE_DIR}/sources.list" 2>/dev/null || true
  echo "ensure_apt_packages: apt source scope (official Ubuntu only):${kept:- (none)}"
  [ -z "$skipped" ] || echo "ensure_apt_packages: not refreshed (no verified official entries):${skipped}"
}

# --- helpers -------------------------------------------------------------
missing_packages() {
  local p cand
  for p in "$@"; do
    cand="$($APT_CACHE "${APT_SCOPE[@]}" policy "$p" 2>/dev/null | awk '/Candidate:/ {print $2; exit}')"
    if [ -z "$cand" ] || [ "$cand" = "(none)" ]; then
      echo "$p"
    fi
  done
}

source_files() {
  [ -f "$SOURCES_LIST" ] && echo "$SOURCES_LIST"
  if [ -d "$SOURCES_DIR" ]; then
    find "$SOURCES_DIR" -maxdepth 1 -type f \( -name '*.list' -o -name '*.sources' \) | sort
  fi
}

diagnose() {
  echo "---- apt source diagnostics (release ${codename}, arch ${arch}) ----" >&2
  local f
  while read -r f; do
    [ -n "$f" ] || continue
    echo "## $f" >&2
    grep -vE '^\s*(#|$)' "$f" >&2 || echo "(no active entries)" >&2
  done < <(source_files)
  echo "---- scoped official source set used by apt ----" >&2
  for f in "${SCOPE_DIR}"/parts/*; do
    [ -f "$f" ] || { echo "(empty)" >&2; break; }
    echo "## scope/$(basename "$f")" >&2
    cat "$f" >&2
  done
  echo "---- end diagnostics ----" >&2
}

# True when an enabled entry for an official archive URI, this release and all
# required components already exists (one-line or deb822 format).
has_official_archive() {
  local f
  while read -r f; do
    [ -n "$f" ] || continue
    case "$f" in
      *.sources)
        # Evaluate each deb822 stanza separately.
        if awk -v uris="$known_uris" -v suite="$codename" -v comps="$COMPONENTS" '
          function check() {
            if (enabled && has_uri && has_suite) {
              n = split(comps, need, " ")
              ok = 1
              for (i = 1; i <= n; i++) if (!(need[i] in have)) ok = 0
              if (ok) found = 1
            }
          }
          function reset() { enabled = 1; has_uri = 0; has_suite = 0; delete have }
          BEGIN { reset(); found = 0; nu = split(uris, ok_uri, " "); for (i = 1; i <= nu; i++) known[ok_uri[i]] = 1 }
          /^[ \t]*$/ { check(); reset(); next }
          /^[ \t]*#/ { next }
          {
            key = tolower($1); sub(/:$/, "", key)
            if (key == "enabled" && tolower($2) == "no") enabled = 0
            if (key == "types") { t = 0; for (i = 2; i <= NF; i++) if ($i == "deb") t = 1; if (!t) enabled = 0 }
            if (key == "uris") for (i = 2; i <= NF; i++) { u = $i; sub(/\/$/, "", u); if (u in known) has_uri = 1 }
            if (key == "suites") for (i = 2; i <= NF; i++) if ($i == suite) has_suite = 1
            if (key == "components") for (i = 2; i <= NF; i++) have[$i] = 1
          }
          END { check(); exit(found ? 0 : 1) }
        ' "$f"; then
          return 0
        fi
        ;;
      *)
        if awk -v uris="$known_uris" -v suite="$codename" -v comps="$COMPONENTS" '
          BEGIN { nu = split(uris, ok_uri, " "); for (i = 1; i <= nu; i++) known[ok_uri[i]] = 1 }
          /^[ \t]*deb[ \t]/ {
            line = $0; sub(/\[[^]]*\]/, "", line); n = split(line, w, /[ \t]+/)
            u = w[2]; sub(/\/$/, "", u)
            if (!(u in known) || w[3] != suite) next
            delete have; for (i = 4; i <= n; i++) have[w[i]] = 1
            m = split(comps, need, " "); ok = 1
            for (i = 1; i <= m; i++) if (!(need[i] in have)) ok = 0
            if (ok) found = 1
          }
          END { exit(found ? 0 : 1) }
        ' "$f"; then
          return 0
        fi
        ;;
    esac
  done < <(source_files)
  return 1
}

install_packages() {
  retry $APT_GET "${APT_SCOPE[@]}" install -y --no-install-recommends "$@"
}

# --- main ----------------------------------------------------------------
build_scope
retry $APT_GET "${APT_SCOPE[@]}" update || { diagnose; die "package index refresh failed"; }

mapfile -t missing < <(missing_packages "$@")
if [ "${#missing[@]}" -eq 0 ]; then
  install_packages "$@"
  exit 0
fi
echo "⚠️ no installation candidate for: ${missing[*]}" >&2
diagnose

if has_official_archive; then
  die "official archive for ${codename} (${COMPONENTS}) is configured and refreshed, yet ${missing[*]} has no candidate; not adding sources"
fi

fg_source="${SOURCES_DIR}/${FG_SOURCE_NAME}"
if [ -e "$fg_source" ]; then
  die "${fg_source} already present and ${missing[*]} still unavailable; refusing to rewrite"
fi
[ -r "$KEYRING" ] || die "Ubuntu archive keyring ${KEYRING} missing; refusing to add an unsigned source"

echo "ℹ️ no enabled official Ubuntu archive entry for ${codename} (${COMPONENTS}); adding ${fg_source}" >&2
cat <<EOF | $WRITE "$fg_source" >/dev/null
# Added by tools/ci/ensure_apt_packages.sh (FG-CI-RUNNER-APT-RESILIENCE-001):
# the runner image had no enabled official archive entry for ${codename}.
Types: deb
URIs: ${archive_uri}
Suites: ${codename} ${codename}-updates ${codename}-backports
Components: ${COMPONENTS}
Signed-By: ${KEYRING}

Types: deb
URIs: ${security_uri}
Suites: ${codename}-security
Components: ${COMPONENTS}
Signed-By: ${KEYRING}
EOF

build_scope
retry $APT_GET "${APT_SCOPE[@]}" update || { diagnose; die "package index refresh failed after adding ${fg_source}"; }
mapfile -t still < <(missing_packages "$@")
if [ "${#still[@]}" -ne 0 ]; then
  diagnose
  die "still no installation candidate for: ${still[*]}"
fi
install_packages "$@"
