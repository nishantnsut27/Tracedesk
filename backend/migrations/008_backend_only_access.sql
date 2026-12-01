DO $$
DECLARE
    app_schema name := current_schema();
    grantees text;
    table_name text;
    table_ref text;
    routine text;
    routine_ref text;
BEGIN
    SELECT 'PUBLIC' || coalesce(', ' || string_agg(quote_ident(rolname), ', ' ORDER BY rolname), '')
    INTO grantees
    FROM pg_catalog.pg_roles
    WHERE rolname IN ('anon', 'authenticated', 'service_role');

    -- The evidence functions resolve application objects in this schema.
    EXECUTE format('REVOKE CREATE ON SCHEMA %I FROM %s', app_schema, grantees);

    FOREACH table_name IN ARRAY ARRAY[
        'account_roles', 'account_security', 'arrival_clock', 'auth_tokens',
        'automatic_attempt_imports', 'automatic_attempts', 'automatic_daily_allowance',
        'automatic_deliveries', 'automatic_incidents', 'automatic_issues', 'automatic_notifications',
        'collections', 'demo_cases', 'demo_datasets', 'email_deliveries', 'email_jobs',
        'error_signatures', 'evidence', 'evidence_arrivals', 'evidence_error_tags', 'evidence_index',
        'incidents', 'investigations', 'platform_migrations', 'runs', 'schema_version',
        'sentry_automation', 'sentry_connections', 'sentry_deliveries', 'sentry_imports',
        'sentry_oauth_states', 'sentry_source_keys', 'sessions', 'supplements', 'users'
    ] LOOP
        table_ref := format('%I.%I', app_schema, table_name);
        EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', table_ref);
        EXECUTE format('REVOKE ALL PRIVILEGES ON TABLE %s FROM %s', table_ref, grantees);
    END LOOP;

    FOREACH routine IN ARRAY ARRAY[
        'index_failure_tags(text,jsonb)', 'index_failure_tags_v1(text,jsonb)',
        'index_failure_tags_v2(text,jsonb)', 'index_observation()',
        'observation_signature_text(jsonb)', 'source_timestamp(text)'
    ] LOOP
        routine_ref := format('%I.%s', app_schema, routine);
        EXECUTE format('ALTER FUNCTION %s SET search_path TO pg_catalog, %I, pg_temp', routine_ref, app_schema);
        EXECUTE format('REVOKE EXECUTE ON FUNCTION %s FROM %s', routine_ref, grantees);
    END LOOP;
END $$;
