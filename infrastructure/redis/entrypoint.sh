#!/bin/sh
# Render the ACL file (SHA-256 password hashes) from environment passwords, then start Redis
# with AOF persistence.
# Passwords must be [A-Za-z0-9_-]{16,}.
set -eu
umask 077
render=/tmp/users.acl
grep -v -e "^#" -e "^\s*$" /etc/redis/users.acl.template > "$render"  # ACL files allow no comments
for name in ADMIN API SCHEDULER INGESTOR WORKER; do
  eval "value=\${REDIS_${name}_PASSWORD:-}"
  case "$value" in
    ""|*[!A-Za-z0-9_-]*) echo "REDIS_${name}_PASSWORD must be set to [A-Za-z0-9_-]{16,}" >&2; exit 1 ;;
  esac
  if [ "${#value}" -lt 16 ]; then echo "REDIS_${name}_PASSWORD is too short" >&2; exit 1; fi
  hash=$(printf '%s' "$value" | sha256sum | cut -d' ' -f1)
  sed -i "s/@${name}@/${hash}/" "$render"
done
# Optional users: rendered only when their password is set.
for name in CANARY; do
  eval "value=\${REDIS_${name}_PASSWORD:-}"
  lower=$(printf '%s' "$name" | tr 'A-Z' 'a-z')
  if [ -z "$value" ]; then sed -i "/^user ${lower} /d" "$render"; continue; fi
  case "$value" in
    *[!A-Za-z0-9_-]*) echo "REDIS_${name}_PASSWORD must be [A-Za-z0-9_-]{16,}" >&2; exit 1 ;;
  esac
  if [ "${#value}" -lt 16 ]; then echo "REDIS_${name}_PASSWORD is too short" >&2; exit 1; fi
  hash=$(printf '%s' "$value" | sha256sum | cut -d' ' -f1)
  sed -i "s/@${name}@/${hash}/" "$render"
done
# Persistence (review finding I4): kill switches, revocation markers, cumulative budgets and the
# nonce/grant stores must survive a restart. AOF, fsync every second, on the `redisdata` volume
# mounted at /data; no RDB snapshots. Production durability and HA are M9
# (docs/operations/kill-switch.md).
exec redis-server --aclfile "$render" --dir /data --appendonly yes --appendfsync everysec --save ""
