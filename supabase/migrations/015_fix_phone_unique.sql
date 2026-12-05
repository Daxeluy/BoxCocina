DO $migration$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM public.users
    GROUP BY phone
    HAVING pg_catalog.count(*) > 1
  ) THEN
    RAISE EXCEPTION 'Cannot enforce global phone uniqueness: duplicate phone numbers exist in public.users.';
  END IF;

  IF NOT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_constraint
    WHERE conrelid = 'public.users'::regclass
      AND conname = 'users_phone_unique'
  ) THEN
    ALTER TABLE public.users
      ADD CONSTRAINT users_phone_unique UNIQUE (phone);
  END IF;
END;
$migration$;
