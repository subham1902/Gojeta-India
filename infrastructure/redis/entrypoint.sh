#!/bin/sh
# Render the ACL file (SHA-256 password hashes) from environment passwords, then start Redis.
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
exec redis-server --aclfile "$render" --save "" --appendonly no
