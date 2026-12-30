#!/usr/bin/env sh
# Runs the chart's backup and restore scripts against a PostgreSQL of its own,
# with the Broker's real migrations. As CI does:
#   docker run --rm -u postgres -v "$PWD:/src:ro" postgres:18-alpine sh /src/test/db-backup.sh
# or with initdb and pg_ctl in PATH: test/db-backup.sh
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
files="$root/charts/kguardian/files"
tmp=$(mktemp -d)
trap 'pg_ctl -D "$tmp/pg" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
export PGHOST="$tmp" PGPORT="${KG_TEST_PORT:-55477}" PGUSER=rust PGPASSWORD=s3cret-pw PGDATABASE=kube
export BACKUP_DIR="$tmp/backup" KEEP=2 WAIT_TRIES=1
mkdir "$BACKUP_DIR"
initdb -D "$tmp/pg" -U rust --auth=trust >/dev/null
pg_ctl -D "$tmp/pg" -o "-c listen_addresses='' -k $tmp -p $PGPORT -c fsync=off" -w -l "$tmp/log" start >/dev/null
createdb kube

ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1" >&2; cat "$tmp/out" >&2 2>/dev/null || true; exit 1; }
q() { psql -qXAt -v ON_ERROR_STOP=1 -c "$1"; }
backup() { sh "$files/db-backup.sh" >"$tmp/out" 2>&1; }
restore() { FILE="${1:-latest}" sh "$files/db-restore.sh" >"$tmp/out" 2>&1; }
count() { ls "$BACKUP_DIR" | grep -cE '^kguardian-.*Z-[0-9]{14}\.dump$' || true; }
schema() { pg_dump -Fc | pg_restore --list | sed -n "s/^[0-9]*; [0-9]* [0-9]* //p" | grep -vE "EXTENSION|TOC Entries" | sort; }

for m in "$root"/broker/db/migrations/*/up.sql; do
  psql -qX1 -v ON_ERROR_STOP=1 -f "$m" >/dev/null 2>"$tmp/out" || bad "migration $m"
done
q "CREATE TABLE __diesel_schema_migrations (version VARCHAR(50) PRIMARY KEY, run_on TIMESTAMP NOT NULL DEFAULT now());
   INSERT INTO __diesel_schema_migrations VALUES ('1', '2026-01-02 03:04:05');
   INSERT INTO api_keys (name, hash, hint, created_by, expires_at) SELECT n, n || '-hash', 'x', 'ann', now() + interval '1 day' FROM unnest(ARRAY['stays', 'goes']) n;
   INSERT INTO scim_users (id, user_name, name_key, active) VALUES ('1', 'ann', 'ann', true), ('2', 'bob', 'bob', true), ('3', 'cy', 'cy', true);
   INSERT INTO scim_groups (id, display_name) VALUES ('g', 'ops');
   INSERT INTO scim_members VALUES ('g', '1'), ('g', '3');
   CREATE EXTENSION pg_stat_statements;
   CREATE TABLE marker (v TEXT); INSERT INTO marker VALUES ('first')"
schema >"$tmp/schema"

createdb empty
if PGDATABASE=empty backup; then bad "an empty database must not be backed up"; fi
[ "$(count)" = 0 ] || bad "no file of it"
ok "a database the Broker has not set up is not backed up"

backup || bad "a backup"
[ "$(count)" = 1 ] && [ -z "$(ls -A "$BACKUP_DIR" | grep unfinished || true)" ] || bad "one file, and nothing unfinished"
[ "$(q "SELECT bytes > 0 AND file LIKE 'kguardian-%' FROM db_backup")" = t ] || bad "the Health page is told"
first=$(ls "$BACKUP_DIR" | grep '\.dump$')
[ "$(ls -l "$BACKUP_DIR/$first" | cut -c5-10)" = "------" ] || bad "only its owner reads it"
ok "a backup is written, and noted for the Health page"

q "UPDATE marker SET v = 'second'; UPDATE api_keys SET revoked_at = now() WHERE name = 'goes';
   UPDATE scim_users SET active = false WHERE id = '2'; DELETE FROM scim_members WHERE user_id = '3'; INSERT INTO scim_former VALUES ('old');
   INSERT INTO scim_users (id, user_name, name_key, emails, active) VALUES ('4', 'dee', 'dee', '[{\"value\": \"dee@x\"}]', false)"
psql -qXAt -c "SELECT pg_sleep(30)" >/dev/null 2>&1 & s=$!
sleep 1
if restore; then bad "a restore with the Broker connected must be refused"; fi
grep -q "Scale the Broker to 0" "$tmp/out" || bad "says what to do"
psql -qXAt -d postgres -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'kube'" >/dev/null
wait $s 2>/dev/null || true
[ "$(q 'SELECT v FROM marker')" = second ] || bad "unchanged"
ok "a restore is refused while anything is connected"

restore || bad "a restore"
[ "$(q 'SELECT v FROM marker')" = first ] || bad "the data of the backup"
schema | diff "$tmp/schema" - >&2 || bad "the schema is the same"
old=$(psql -qXAt -d postgres -c "SELECT datname FROM pg_database WHERE datname LIKE 'kube_before_%'")
[ "$(psql -qXAt -d "$old" -c 'SELECT v FROM marker')" = second ] || bad "the database from before is kept"
[ "$(q "SELECT string_agg(name || (revoked_at IS NULL), ',' ORDER BY name) FROM api_keys")" = goesfalse,staystrue ] || bad "a key revoked since must not work again"
grep -q 'they are revoked: goes' "$tmp/out" || bad "says which"
people() { q "SELECT string_agg(user_name || active || (SELECT count(*) FROM scim_members WHERE user_id = u.id), ',' ORDER BY id) || (SELECT count(*) FROM scim_former) FROM scim_users u"; }
[ "$(people)" = anntrue1,bobfalse0,cytrue0,deefalse01 ] || bad "nobody gets back what they lost since: $(people)"
ok "a restore brings back data and schema, and keeps the database from before"

# Damaged, foreign and missing files leave everything as it is.
head -c 20000 "$BACKUP_DIR/$first" >"$BACKUP_DIR/cut.dump"
createdb other && pg_dump -Fc -d other -f "$BACKUP_DIR/other.dump"
for f in cut.dump other.dump missing.dump "../$first"; do
  if restore "$f"; then bad "$f must be refused"; fi
done
[ "$(q 'SELECT v FROM marker')" = first ] || bad "unchanged by them"
[ "$(psql -qXAt -d postgres -c "SELECT count(*) FROM pg_database WHERE datname = 'kube_restoring'")" = 0 ] || bad "nothing left over"
ok "a damaged, foreign or missing file changes nothing"

for _ in 1 2; do sleep 1; backup || bad "another backup"; done
[ "$(count)" = 2 ] && [ ! -e "$BACKUP_DIR/$first" ] || bad "the two newest are kept"
[ -e "$BACKUP_DIR/cut.dump" ] || bad "files of other names stay"
ok "only the newest are kept, and other files stay"

# The volume was lost, and the Broker set a new database up.
before=$(ls "$BACKUP_DIR" | grep '20260102030405' | sort)
q "UPDATE __diesel_schema_migrations SET run_on = '2026-06-07 08:09:10'"
for _ in 1 2 3; do sleep 1; backup || bad "a backup of the new one"; done
[ "$(ls "$BACKUP_DIR" | grep '20260102030405' | sort)" = "$before" ] || bad "those from before are kept"
[ "$(count)" = 4 ] || bad "two of each"
grep -q '2 files are of an earlier database' "$tmp/out" || bad "says so"
if restore; then bad "which one must be said"; fi
grep -q "Set FILE" "$tmp/out" || bad "says what to do"
restore "$(echo "$before" | tail -n 1)" || bad "one by name"
[ "$(q "SELECT count(*) FROM api_keys WHERE revoked_at IS NULL")" = 1 ] || bad "a key that works goes on working"
q "DELETE FROM api_keys; DELETE FROM scim_users; DELETE FROM scim_former"
sleep 1; KEEP_KEYS=true restore "$(echo "$before" | tail -n 1)" || bad "keys kept on request"
[ "$(q "SELECT count(*) FROM api_keys WHERE revoked_at IS NULL")" = 1 ] || bad "the keys of the backup"
[ "$(q "SELECT count(*) FROM scim_users")" = 4 ] || bad "a database that knows nobody deactivates nobody"
sleep 1; restore "$(echo "$before" | tail -n 1)" || bad "and once more"
[ "$(q "SELECT min(run_on) FROM __diesel_schema_migrations")" = "2026-01-02 03:04:05" ] || bad "the one from before"
ok "a database that starts anew pushes no backup out"

long=$(printf 'x%.0s' $(seq 1 63))
createdb "$long"
if PGDATABASE="$long" restore "$(echo "$before" | tail -n 1)"; then bad "a name that is too long must be refused"; fi
[ "$(psql -qXAt -d postgres -c "SELECT count(*) FROM pg_database WHERE datname = '$long'")" = 1 ] || bad "that database is still there"
ok "a database whose name is too long is left alone"

BACKUP_DIR="$tmp/nowhere"
if sh "$files/db-backup.sh" check >"$tmp/out" 2>&1; then bad "a volume that cannot be written"; fi
BACKUP_DIR="$tmp/backup"
sh "$files/db-backup.sh" check >"$tmp/out" 2>&1 || bad "the check"
ok "the check says whether backups can be written"

if PGDATABASE=nope backup; then bad "a failed dump must fail the job"; fi
[ "$(count)" = 4 ] && [ -z "$(ls -A "$BACKUP_DIR" | grep unfinished || true)" ] || bad "older backups stay"
ok "a failed backup removes nothing"

q "DROP TABLE scim_members, scim_groups, scim_users, scim_former, scim_state"
sleep 1; backup || bad "a backup from before SCIM"
early=$(ls -t "$BACKUP_DIR" | grep '^kguardian-.*\.dump$' | head -n 1)
psql -qX1 -v ON_ERROR_STOP=1 -f "$root"/broker/db/migrations/*_scim/up.sql
q "INSERT INTO scim_users (id, user_name, name_key, active) VALUES ('9', 'eve', 'eve', false)"
sleep 1; restore "$early" || bad "one from before SCIM"
[ "$(people)" = evefalse00 ] || bad "who was deactivated stays so: $(people)"
psql -qX1 -v ON_ERROR_STOP=1 -f "$root"/broker/db/migrations/*_scim/up.sql 2>/dev/null || bad "the migration after it"
[ "$(people)" = evefalse00 ] || bad "and after the migration"
ok "people deactivated since a backup from before SCIM stay so"

q "DROP TABLE db_backup"
sleep 1
backup || bad "an older Broker's database"
ok "a database without the Health page's table is backed up too"
if grep -rq "$PGPASSWORD" "$tmp/out" "$BACKUP_DIR"; then bad "the password was written"; fi
echo "all passed"
