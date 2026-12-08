"""Rehearse the platform schema on the separate Supabase test project only."""
import argparse
import hashlib
import json
import logging
import os
import sys
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend import config, postgres, postgres_migrations
from backend.postgres_migrations import MIGRATIONS, migrate
from psycopg import sql
from psycopg_pool import PoolTimeout


def load_credentials(path):
    values = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line.strip() and not line.lstrip().startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    for name in ("DESK_DATABASE_URL", "DESK_TEST_DATABASE_URL"):
        if not values.get(name):
            raise ValueError("The private credential file must contain both working and test database URLs.")
    for name in ("DESK_DATABASE_URL", "DESK_TEST_DATABASE_URL", "DESK_DATABASE_POOL_MAX"):
        if name in values:
            os.environ[name] = values[name]


def verify_backend_only(conn, schema):
    tables = conn.execute("""
        SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
               row_security_active(c.oid) AS rls_applies_to_backend,
               EXISTS (SELECT 1 FROM pg_policy WHERE polrelid = c.oid) AS has_policy,
               EXISTS (
                   SELECT 1 FROM pg_roles r
                   WHERE r.rolname IN ('anon', 'authenticated', 'service_role')
                     AND (has_table_privilege(r.oid, c.oid,
                             CASE WHEN current_setting('server_version_num')::integer >= 170000
                                  THEN 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN'
                                  ELSE 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER' END)
                          OR has_any_column_privilege(r.oid, c.oid, 'SELECT,INSERT,UPDATE,REFERENCES'))
               ) AS api_access
        FROM pg_class c
        WHERE c.relnamespace = %s::regnamespace AND c.relkind = 'r'
    """, (schema,)).fetchall()
    if len(tables) != 36:
        raise ValueError("Expected 36 TraceDesk tables in the isolated schema.")
    for table in tables:
        if (not table["relrowsecurity"] or table["relforcerowsecurity"] or table["rls_applies_to_backend"]
                or table["has_policy"] or table["api_access"]):
            raise ValueError(f"Backend-only table access check failed for {table['relname']}.")
    routines = conn.execute("""
        SELECT p.proname, p.prosecdef, p.proconfig,
               EXISTS (
                   SELECT 1 FROM pg_roles r
                   WHERE r.rolname IN ('anon', 'authenticated', 'service_role')
                     AND has_function_privilege(r.oid, p.oid, 'EXECUTE')
               ) AS api_access
        FROM pg_proc p
        WHERE p.pronamespace = %s::regnamespace
    """, (schema,)).fetchall()
    path = f"search_path=pg_catalog, {schema}, pg_temp"
    if len(routines) != 6:
        raise ValueError("Expected six TraceDesk functions in the isolated schema.")
    for routine in routines:
        if routine["prosecdef"] or path not in (routine["proconfig"] or []) or routine["api_access"]:
            raise ValueError(f"Backend-only function access check failed for {routine['proname']}.")
    roles = conn.execute("""
        SELECT count(*) AS api_roles,
               count(*) FILTER (WHERE has_schema_privilege(oid, %s::text, 'CREATE')) AS schema_creators
        FROM pg_roles WHERE rolname IN ('anon', 'authenticated', 'service_role')
    """, (schema,)).fetchone()
    if roles["api_roles"] != 3 or roles["schema_creators"]:
        raise ValueError("The Supabase API roles must exist and lack CREATE in the application schema.")


def seed_evidence_owner(conn):
    conn.execute("""
        INSERT INTO users(id,name,email,password_hash,created_at)
        VALUES('rehearsal','Rehearsal','fixture@example.invalid','fixture','2026-01-01')
    """)
    conn.execute("""
        INSERT INTO collections(id,user_id,title,symptom,source_type,created_at,fingerprint,summary)
        VALUES('rehearsal','rehearsal','Rehearsal','','rehearsal','2026-01-01','fixture','{}')
    """)


def evidence_probe(conn, identifier):
    conn.execute("""
        INSERT INTO evidence(id,user_id,collection_id,kind,service,timestamp,payload)
        VALUES(%s,'rehearsal','rehearsal','log','fixture','2026-01-01T00:00:00Z',
               '{"trace_id":"fixture","level":"warn","message":"rehearsal","source_line":4}')
    """, (identifier,))
    probe = evidence_snapshot(conn, identifier)
    if (probe is None or not probe["observed_at"] or probe["trace_id"] != "fixture"
            or probe["level"] != "warning" or probe["source_line"] != 4
            or probe["tag_versions"] != ["signatures-v1", "signatures-v2"]):
        raise ValueError("Evidence insertion did not populate the expected timestamp, index and tags.")
    return probe


def evidence_snapshot(conn, identifier):
    return conn.execute("""
        SELECT e.payload, e.user_id, e.collection_id, a.sequence, i.observed_at, i.trace_id, i.level, i.source_line,
               ARRAY(SELECT DISTINCT t.version FROM evidence_error_tags t WHERE t.evidence_id = e.id ORDER BY t.version)
                   AS tag_versions
        FROM evidence e JOIN evidence_arrivals a ON a.evidence_id = e.id
        JOIN evidence_index i ON i.evidence_id = e.id
        WHERE e.id = %s
    """, (identifier,)).fetchone()


def rehearse_upgrade(target, schema):
    with postgres.connection(target, schema) as conn:
        versions_before_hardening = tuple(entry for entry in MIGRATIONS if entry[0] <= 7)
        with patch.object(postgres_migrations, "MIGRATIONS", versions_before_hardening):
            migrate(conn)
        seed_evidence_owner(conn)
        before = evidence_probe(conn, "existing")
        history = conn.execute("SELECT * FROM platform_migrations ORDER BY version").fetchall()

    with postgres.connection(target, schema) as conn:
        # Mirror existing grants on public tables without exposing fixtures in the test project.
        conn.execute("GRANT SELECT ON users TO anon")
        conn.execute("GRANT SELECT (email) ON users TO authenticated")
        conn.execute("GRANT EXECUTE ON FUNCTION index_failure_tags(text,jsonb) TO service_role")
        conn.execute(sql.SQL("GRANT CREATE ON SCHEMA {} TO PUBLIC, anon").format(sql.Identifier(schema)))

        migrate(conn)
        verify_backend_only(conn, schema)
        upgraded = conn.execute("SELECT * FROM platform_migrations ORDER BY version").fetchall()
        new_versions = [version for version, _ in MIGRATIONS if version > 7]
        if upgraded[:len(history)] != history or [row["version"] for row in upgraded[len(history):]] != new_versions:
            raise ValueError("The upgrade did not append the pending migrations to the existing history.")
        if evidence_snapshot(conn, "existing") != before:
            raise ValueError("The upgrade changed retained evidence, indexes or arrival order.")
        if evidence_probe(conn, "after-upgrade")["sequence"] != before["sequence"] + 1:
            raise ValueError("Evidence arrival ordering changed after the upgrade.")


def rehearsal():
    working = os.environ.get("DESK_DATABASE_URL", "")
    if not working or postgres.target_identity(working)[0] != "supabase":
        raise ValueError("Configure the Supabase production URL for identity comparison; production will not be contacted.")
    target = postgres.test_target()
    if postgres.target_identity(target)[0] != "supabase":
        raise ValueError("Configure a separate Supabase test Session pooler URL.")
    schema = "test_supabase_" + os.urandom(12).hex()
    upgrade_schema = schema + "_upgrade"
    created = False
    result = {"production_contacted": False, "schema": schema, "checks": {}}
    try:
        with postgres.connection(target) as conn:
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
            conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(upgrade_schema)))
        created = True
        print("Created isolated schema on the test project. Applying all platform migrations.", flush=True)
        with postgres.connection(target, schema) as conn:
            if not conn.pgconn.ssl_in_use:
                raise ValueError("The test connection must use TLS.")
            migrate(conn)
            ledger = conn.execute("SELECT version,digest,applied_at FROM platform_migrations ORDER BY version").fetchall()
            expected = [(version, hashlib.sha256(statement.encode()).hexdigest()) for version, statement in MIGRATIONS]
            if [(row["version"], row["digest"]) for row in ledger] != expected:
                raise ValueError("Migration versions or checksums did not match.")
            verify_backend_only(conn, schema)
            seed_evidence_owner(conn)
            evidence_probe(conn, "fresh")
            conn.execute("CREATE TABLE compatibility_probe(value INTEGER PRIMARY KEY)")
            with conn.pipeline():
                conn.execute("INSERT INTO compatibility_probe VALUES(%s)", (1,))
                conn.execute("INSERT INTO compatibility_probe VALUES(%s)", (2,))
            if conn.execute("SELECT SUM(value) AS total FROM compatibility_probe").fetchone()["total"] != 3:
                raise ValueError("Pipelined transactions did not retain their results.")
        result["checks"].update(verified_tls=True, migrations=True, query_pipelining=True, transactions_commit=True,
                                fresh_backend_access=True)
        try:
            with postgres.connection(target, schema) as conn:
                conn.execute("INSERT INTO compatibility_probe VALUES(3)")
                raise RuntimeError("intentional rollback")
        except RuntimeError:
            pass
        with postgres.connection(target, schema) as conn:
            if conn.execute("SELECT COUNT(*) AS n FROM compatibility_probe WHERE value=3").fetchone()["n"]:
                raise ValueError("The rolled-back record was retained.")
        result["checks"]["transactions_rollback"] = True
        print("Migrations, TLS and pipelined commit/rollback passed. Checking locks and pool bounds.", flush=True)
        maximum = postgres.pool(target).max_size
        if maximum < 2:
            raise ValueError("The rehearsal requires DESK_DATABASE_POOL_MAX between 2 and 5 for its lock check.")
        with postgres.connection(target, schema) as first:
            postgres.lock(first, "compatibility-probe")
            with postgres.connection(target, schema) as second:
                acquired = second.execute("SELECT pg_try_advisory_xact_lock(hashtextextended(current_schema() || ':' || %s,0)) AS acquired", ("compatibility-probe",)).fetchone()["acquired"]
                if acquired:
                    raise ValueError("The advisory lock did not serialize separate connections.")
        with postgres.connection(target, schema) as conn:
            acquired = conn.execute("SELECT pg_try_advisory_xact_lock(hashtextextended(current_schema() || ':' || %s,0)) AS acquired", ("compatibility-probe",)).fetchone()["acquired"]
            if not acquired:
                raise ValueError("The completed transaction did not release its advisory lock.")
        result["checks"]["advisory_locks"] = True
        pool = postgres.pool(target)
        with ExitStack() as stack:
            connections = [stack.enter_context(postgres.connection(target, schema)) for _ in range(maximum)]
            if len({conn.info.backend_pid for conn in connections}) != maximum:
                raise ValueError("Session pooler connections did not retain separate database sessions.")
            try:
                with pool.connection(timeout=.2):
                    raise ValueError("The connection pool exceeded its configured maximum.")
            except PoolTimeout:
                pass
        if pool.get_stats()["pool_size"] > 5:
            raise ValueError("The connection pool exceeded five connections.")
        result["checks"]["connection_pool"] = True
        result["pool_max"] = maximum
        postgres.close()
        print("Locks and pool bounds passed. Reconnecting and checking migration idempotency.", flush=True)
        with postgres.connection(target, schema) as conn:
            migrate(conn)
            restarted = conn.execute("SELECT version,digest,applied_at FROM platform_migrations ORDER BY version").fetchall()
            if restarted != ledger:
                raise ValueError("Restart changed the applied migration history.")
            if conn.execute("SELECT SUM(value) AS total FROM compatibility_probe").fetchone()["total"] != 3:
                raise ValueError("Committed records did not survive reconnection.")
            invalid = conn.execute("SELECT COUNT(*) AS n FROM pg_constraint WHERE connamespace=%s::regnamespace AND NOT convalidated", (schema,)).fetchone()["n"]
            if invalid:
                raise ValueError("The isolated schema has unvalidated constraints.")
            result["table_count"] = conn.execute("SELECT COUNT(*) AS n FROM pg_class WHERE relnamespace=%s::regnamespace AND relkind='r'", (schema,)).fetchone()["n"] - 1
            conn.execute("SET CONSTRAINTS ALL IMMEDIATE")
        result["checks"].update(restart_idempotency=True, constraints=True, project_separation=True)
        print("Rehearsing the security upgrade against existing evidence and grants.", flush=True)
        rehearse_upgrade(target, upgrade_schema)
        result["checks"]["backend_access_upgrade"] = True
        result["migration_count"] = len(ledger)
        return result
    finally:
        if created:
            with postgres.connection(target) as conn:
                # The identifiers are generated here, never accepted from input.
                conn.execute(sql.SQL("DROP SCHEMA {}, {} CASCADE").format(
                    sql.Identifier(schema), sql.Identifier(upgrade_schema)))
            result["test_schema_removed"] = True
        postgres.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--env-file", type=Path, help="Ignored private file containing both Session pooler URLs; only this process uses it.")
    parser.add_argument("--output", type=Path, required=True, help="New local JSON verification manifest.")
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("Use a new manifest filename to preserve previous results.")
    if args.env_file:
        load_credentials(args.env_file)
    logging.getLogger("psycopg.pool").disabled = True
    result = rehearsal()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        raise SystemExit("Test-project rehearsal failed (" + type(error).__name__ + "). Connection details are withheld; inspect project access/configuration and retry with a new manifest.") from None
