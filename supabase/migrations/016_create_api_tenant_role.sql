-- Migration 016: Create api_tenant role for RLS-enforced tenant queries
DO $migration$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'api_tenant'
  ) THEN
    CREATE ROLE api_tenant
      NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOINHERIT NOLOGIN NOREPLICATION NOBYPASSRLS;
  END IF;
END;
$migration$;

GRANT USAGE ON SCHEMA public TO api_tenant;
GRANT SELECT ON TABLE public.tenants TO api_tenant;
GRANT SELECT ON TABLE public.users   TO api_tenant;
GRANT api_tenant TO authenticated;
