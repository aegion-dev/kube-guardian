#!/bin/sh
# Puts a dump from $BACKUP_DIR in place of kguardian's database. The dump is
# loaded into a new database first, and the present one is renamed, not
# deleted. $FILE is a file name, or "latest". Tested by test/db-backup.sh.
# Needs PGHOST, PGPORT, PGUSER, PGPASSWORD and PGDATABASE.
set -eu
: "${BACKUP_DIR:=/backup}" "${FILE:=latest}"
db="$PGDATABASE"
new="${db}_restoring"
old="${db}_before_$(date -u +%Y%m%d%H%M%S)"
fail() { echo "FATAL: $*" >&2; exit 1; }
# PostgreSQL cuts longer names, and would then take one database for another.
[ "$(printf %s "$old" | wc -c)" -le 63 ] || fail "the name of the database is too long for this"
# Not in the database that is about to be renamed.
sql() { psql --no-password -qXAt -v ON_ERROR_STOP=1 -v db="$db" -v new="$new" -v old="$old" -d postgres; }
in_db() { psql --no-password -qXAt -v ON_ERROR_STOP=1 -d "$@"; }

exec 9>"$BACKUP_DIR/.lock"
flock -n 9 || fail "a backup or another restore is running"

if [ "$FILE" = latest ]; then
  all=$(ls "$BACKUP_DIR" | grep -E '^kguardian-[0-9]{8}T[0-9]{6}Z-[0-9]{14}\.dump$' | sort || true)
  [ -n "$all" ] || fail "there is no backup in $BACKUP_DIR"
  FILE=$(echo "$all" | tail -n 1)
  # Whoever restores after a loss wants the one from before it.
  [ "$(echo "$all" | sed 's/.*-//' | sort -u | wc -l)" -eq 1 ] ||
    fail "the backups are of more than one database. Set FILE to the one you want: $(echo "$all" | tr '\n' ' ')"
fi
case "$FILE" in */*) fail "FILE is a file name in $BACKUP_DIR, not a path" ;; esac
[ -f "$BACKUP_DIR/$FILE" ] || fail "there is no $FILE. There are: $(ls "$BACKUP_DIR" | tr '\n' ' ')"

# PostgreSQL's own workers have no user and are no reason to wait. A Broker that
# was just scaled down needs a moment.
unused() {
  tries="${WAIT_TRIES:-24}"
  while :; do
    n=$(echo "SELECT count(*) FROM pg_stat_activity WHERE datname = :'db' AND usesysid IS NOT NULL;" | sql) ||
      fail "could not ask the server, through its database postgres, who is connected"
    [ "$n" != 0 ] || return 0
    tries=$((tries - 1))
    [ "$tries" -gt 0 ] || return 1
    sleep 5
  done
}
drop_new() { echo 'DROP DATABASE IF EXISTS :"new";' | sql; }
unused || fail "$n connections to $db are open. Scale the Broker to 0 first. Nothing was changed."

echo "loading $FILE into $new"
drop_new
echo 'CREATE DATABASE :"new" TEMPLATE template0;' | sql
load() {
  # kguardian needs no extension. One that an administrator installed could not
  # be created by this user.
  list=$(pg_restore --list "$BACKUP_DIR/$FILE") || return 1
  echo "$list" | grep -vE '^[0-9]+; [0-9]+ [0-9]+ (EXTENSION|COMMENT - EXTENSION) ' |
    pg_restore --no-password --no-owner --no-privileges --exit-on-error --use-list=/dev/stdin --dbname="$new" "$BACKUP_DIR/$FILE" || return 1
  [ "$(in_db "$new" -c "SELECT to_regclass('__diesel_schema_migrations') IS NOT NULL")" = t ]
}
if ! load; then
  drop_new
  fail "$FILE could not be loaded, or is not of kguardian. $db is as it was."
fi

# An API key that was revoked since must not work again. Only those that work in
# the present database go on doing so, unless KEEP_KEYS says that the present
# one is new and knows none. Without a clear answer nothing is swapped.
undo() { drop_new; fail "$1. $db is as it was."; }
has_keys() { in_db "$1" -c "SELECT to_regclass('api_keys') IS NOT NULL"; }
in_new=$(has_keys "$new") || undo "could not read the API keys"
if [ "$in_new" = t ] && [ "${KEEP_KEYS:-false}" != true ]; then
  keys=
  in_present=$(has_keys "$db") || undo "could not read the API keys"
  if [ "$in_present" = t ]; then
    keys=$(in_db "$db" -c "SELECT string_agg(hash, ',') FROM api_keys WHERE revoked_at IS NULL") || undo "could not read the API keys"
  fi
  gone=$(in_db "$new" -v keys="$keys" <<'SQL'
WITH r AS (
  UPDATE api_keys SET revoked_at = timezone('UTC', now()), revoked_by = 'restore of a backup'
  WHERE revoked_at IS NULL AND NOT hash = ANY (string_to_array(:'keys', ',')) RETURNING name)
SELECT string_agg(name, ', ') FROM r;
SQL
  ) || undo "could not revoke API keys"
  [ -z "$gone" ] || echo "these API keys do not work in the present database, so they are revoked: $gone"
fi

# The same for people from the identity provider: nobody gets back what they lost
# since. So those of the present database stay as they are, unless it never had
# any. (A backup from before SCIM has no such tables. The Broker's migration
# leaves them alone when they are there.)
has_people=$(in_db "$db" -c "SELECT to_regclass('scim_former') IS NOT NULL") || undo "could not read the people"
if [ "$has_people" = t ]; then
  has_people=$(in_db "$db" -c "SELECT EXISTS (SELECT 1 FROM scim_users) OR EXISTS (SELECT 1 FROM scim_former)") || undo "could not read the people"
fi
if [ "$has_people" = t ]; then
  # A dump that breaks off must not pass for a short one.
  { pg_dump --no-password --no-owner --no-privileges --clean --if-exists --table='scim_*' --dbname="$db" || echo 'SELECT 1/0;'; } |
    in_db "$new" -1 >/dev/null || undo "could not keep the people from the identity provider"
  echo "people and groups from the identity provider are those of the present database"
fi

if ! unused; then
  drop_new
  fail "something connected to $db meanwhile. Scale the Broker to 0 first. $db is as it was."
fi
sql <<'SQL'
BEGIN;
ALTER DATABASE :"db" RENAME TO :"old";
ALTER DATABASE :"new" RENAME TO :"db";
COMMIT;
SQL
echo "restored $FILE. The database from before is now $old; drop it when you no longer need it."
