CREATE TABLE readiness_activity (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    check_count BIGINT NOT NULL CHECK (check_count > 0),
    last_checked_at TIMESTAMPTZ NOT NULL
);

ALTER TABLE readiness_activity ENABLE ROW LEVEL SECURITY;

DO $$
DECLARE
    grantees text;
BEGIN
    SELECT 'PUBLIC' || coalesce(', ' || string_agg(quote_ident(rolname), ', ' ORDER BY rolname), '')
    INTO grantees
    FROM pg_catalog.pg_roles
    WHERE rolname IN ('anon', 'authenticated', 'service_role');

    EXECUTE format('REVOKE ALL PRIVILEGES ON TABLE %I.readiness_activity FROM %s', current_schema(), grantees);
END $$;
