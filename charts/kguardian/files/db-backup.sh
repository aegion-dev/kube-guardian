#!/bin/sh
# Writes one dump of kguardian's database to $BACKUP_DIR, reads it back, and
# only then removes the oldest beyond $KEEP. Tested by test/db-backup.sh.
# Needs PGHOST, PGPORT, PGUSER, PGPASSWORD and PGDATABASE.
#
# With "check" as its argument it only sees whether it can write there.
set -eu
umask 077
: "${BACKUP_DIR:=/backup}" "${KEEP:=7}"
fail() { echo "FATAL: $*" >&2; exit 1; }
sql() { psql --no-password -qXAt -v ON_ERROR_STOP=1 -c "$1"; }

exec 9>"$BACKUP_DIR/.lock" || fail "cannot write to $BACKUP_DIR"
if [ "${1:-}" = check ]; then
  echo "backups can be written"
  exit 0
fi
flock -n 9 || fail "another backup or a restore is running"

# The database can be starting. One the Broker has not set up is not backed up.
tries="${WAIT_TRIES:-60}"
until [ "$(sql "SELECT to_regclass('__diesel_schema_migrations') IS NOT NULL")" = t ]; do
  tries=$((tries - 1))
  [ "$tries" -gt 0 ] || fail "the database does not answer, or the Broker has not set it up"
  sleep 10
done

# A dump by a newer client does not always load into an older server.
server=$(($(sql "SHOW server_version_num") / 10000))
client=$(pg_dump --version | sed 's/[^0-9]*\([0-9]*\).*/\1/')
[ "$server" = "$client" ] || fail "the server is PostgreSQL $server and database.image is $client: set database.image.tag to one of $server"

# When this database was first set up. A restore keeps it; one that starts anew
# after a loss has another, and so does not push out the backups from before.
born=$(sql "SELECT to_char(min(run_on), 'YYYYMMDDHH24MISS') FROM __diesel_schema_migrations")
[ -n "$born" ] || fail "the Broker has not set the database up"

# What a killed job left behind.
rm -f "$BACKUP_DIR"/.unfinished-*
name="kguardian-$(date -u +%Y%m%dT%H%M%SZ)-$born.dump"
part="$BACKUP_DIR/.unfinished-$name"
trap 'rm -f "$part"' EXIT

pg_dump --format=custom --no-password --file="$part"
# A full read, not only the table of contents.
pg_restore --file=/dev/null "$part"
sync
mv "$part" "$BACKUP_DIR/$name"
size() { wc -c <"$BACKUP_DIR/$1" | tr -d ' '; }
bytes=$(size "$name")
echo "wrote $name, $bytes bytes"

# The names sort by time. Files of other names are not ours.
all() { ls "$BACKUP_DIR" | grep -E '^kguardian-[0-9]{8}T[0-9]{6}Z-[0-9]{14}\.dump$' || true; }
all | { grep -e "-$born\.dump$" || true; } | sort -r | tail -n +"$((KEEP + 1))" | while read -r old; do
  rm -f "$BACKUP_DIR/$old"
  echo "removed $old"
done
others=$(all | grep -cv -e "-$born\.dump$" || true)
[ "$others" = 0 ] || echo "WARN: $others files are of an earlier database and are kept. Delete them when you no longer need them." >&2
echo "there are:"
all | while read -r f; do echo "  $f, $(size "$f") bytes"; done

# For the Health page. A Broker from before this table does not have it.
psql --no-password -qX -v ON_ERROR_STOP=1 -v file="$name" -v bytes="$bytes" <<'SQL' || echo "WARN: could not tell the Health page" >&2
INSERT INTO db_backup (file, bytes, made_at) VALUES (:'file', :'bytes', timezone('UTC', now()))
ON CONFLICT (one) DO UPDATE SET file = EXCLUDED.file, bytes = EXCLUDED.bytes, made_at = EXCLUDED.made_at;
SQL
