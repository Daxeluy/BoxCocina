DROP POLICY IF EXISTS tenants_select_by_tenant_claim ON public.tenants;
DROP POLICY IF EXISTS users_select_by_tenant_claim ON public.users;

CREATE POLICY tenants_select_by_tenant_claim
  ON public.tenants
  FOR SELECT
  TO api_tenant
  USING (id::text = current_setting('app.current_tenant_id', true));

CREATE POLICY users_select_by_tenant_claim
  ON public.users
  FOR SELECT
  TO api_tenant
  USING (tenant_id::text = current_setting('app.current_tenant_id', true));
