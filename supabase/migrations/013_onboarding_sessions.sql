CREATE TABLE public.tenants (
  id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
  name text NOT NULL,
  slug text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);

CREATE TABLE public.users (
  id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES public.tenants (id) ON DELETE CASCADE,
  phone text NOT NULL,
  role text NOT NULL DEFAULT 'owner' CHECK (role = 'owner'),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);

CREATE TABLE public.onboarding_sessions (
  id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
  phone text NOT NULL UNIQUE,
  otp_hash text,
  expires_at timestamptz NOT NULL,
  attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
  verified_at timestamptz,
  consumed_at timestamptz,
  request_count smallint NOT NULL DEFAULT 1 CHECK (request_count BETWEEN 1 AND 5),
  request_window_started_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  last_requested_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  created_at timestamptz NOT NULL DEFAULT pg_catalog.now(),
  updated_at timestamptz NOT NULL DEFAULT pg_catalog.now()
);

ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.onboarding_sessions ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.tenants, public.users, public.onboarding_sessions FROM anon, authenticated;
GRANT SELECT ON TABLE public.tenants, public.users TO authenticated;

CREATE POLICY tenants_select_by_tenant_claim
  ON public.tenants
  FOR SELECT
  TO authenticated
  USING (id::text = COALESCE(auth.jwt() ->> 'tenant_id', ''));

CREATE POLICY users_select_by_tenant_claim
  ON public.users
  FOR SELECT
  TO authenticated
  USING (tenant_id::text = COALESCE(auth.jwt() ->> 'tenant_id', ''));

CREATE FUNCTION public.complete_onboarding(
  p_phone text,
  p_tenant_name text,
  p_slug text
)
RETURNS TABLE (
  tenant_id uuid,
  user_id uuid,
  tenant_name text,
  tenant_slug text,
  user_role text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $function$
DECLARE
  v_session_id uuid;
  v_tenant_id uuid;
  v_user_id uuid;
BEGIN
  SELECT session.id
  INTO v_session_id
  FROM public.onboarding_sessions AS session
  WHERE session.phone = p_phone
    AND session.verified_at >= pg_catalog.now() - interval '10 minutes'
    AND session.consumed_at IS NULL
  FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0001',
      MESSAGE = 'ONBOARDING_VERIFICATION_INVALID';
  END IF;

  IF EXISTS (SELECT 1 FROM public.users AS app_user WHERE app_user.phone = p_phone) THEN
    RAISE EXCEPTION USING
      ERRCODE = 'P0001',
      MESSAGE = 'PHONE_ALREADY_REGISTERED';
  END IF;

  INSERT INTO public.tenants (name, slug)
  VALUES (p_tenant_name, p_slug)
  RETURNING id INTO v_tenant_id;

  INSERT INTO public.users (tenant_id, phone, role)
  VALUES (v_tenant_id, p_phone, 'owner')
  RETURNING id INTO v_user_id;

  UPDATE public.onboarding_sessions
  SET consumed_at = pg_catalog.now(), updated_at = pg_catalog.now()
  WHERE id = v_session_id;

  RETURN QUERY
  SELECT v_tenant_id, v_user_id, p_tenant_name, p_slug, 'owner'::text;
END;
$function$;

REVOKE ALL ON FUNCTION public.complete_onboarding(text, text, text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.complete_onboarding(text, text, text) TO service_role;
