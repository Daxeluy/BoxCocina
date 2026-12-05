import { randomBytes } from 'node:crypto';
import {
  JwtVerificationError,
  getJwtSecretKey,
  signJwt,
  verifyJwt,
  type AppJwtClaims,
} from '@/lib/auth/jwt';
import { getBearerToken } from '@/lib/auth/withTenant';
import { getSupabaseAdmin } from '@/lib/supabase/admin';

export const runtime = 'nodejs';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function slugify(value: string): string {
  const base = value
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);

  return `${base || 'tenant'}-${randomBytes(4).toString('hex')}`;
}

export async function POST(request: Request): Promise<Response> {
  const token = getBearerToken(request);
  if (!token) {
    return Response.json({ error: 'A verified phone token is required.' }, { status: 401 });
  }

  let claims: AppJwtClaims;
  try {
    claims = await verifyJwt(token);
  } catch (error) {
    if (error instanceof JwtVerificationError) {
      return Response.json({ error: 'A verified phone token is required.' }, { status: 401 });
    }
    throw error;
  }

  if (claims.purpose !== 'onboarding' || !claims.phone || claims.phone !== claims.sub) {
    return Response.json({ error: 'A verified phone token is required.' }, { status: 401 });
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: 'Invalid JSON body.' }, { status: 400 });
  }

  if (
    !isRecord(body) ||
    typeof body.business_name !== 'string' ||
    body.business_name.trim().length < 2 ||
    body.business_name.trim().length > 100
  ) {
    return Response.json(
      { error: 'business_name must contain between 2 and 100 characters.' },
      { status: 400 },
    );
  }

  getJwtSecretKey();

  const businessName = body.business_name.trim();
  const { data, error } = await getSupabaseAdmin().rpc('complete_onboarding', {
    p_phone: claims.phone,
    p_tenant_name: businessName,
    p_slug: slugify(businessName),
  });

  if (error) {
    if (error.code === 'P0001' && error.message.includes('ONBOARDING_VERIFICATION_INVALID')) {
      return Response.json({ error: 'The phone verification is invalid or already used.' }, { status: 401 });
    }
    if (error.code === 'P0001' && error.message.includes('PHONE_ALREADY_REGISTERED')) {
      return Response.json({ error: 'This phone number already belongs to an account.' }, { status: 409 });
    }
    throw new Error(`Onboarding failed: ${error.message}`);
  }

  const result = Array.isArray(data) ? data[0] : data;
  if (!result || typeof result.tenant_id !== 'string' || typeof result.user_id !== 'string') {
    throw new Error('Onboarding completed without returning the created tenant and owner.');
  }

  const accessToken = await signJwt(
    {
      sub: claims.phone,
      phone: claims.phone,
      tenant_id: result.tenant_id,
      purpose: 'access',
    },
    60 * 60,
  );

  return Response.json(
    {
      tenant: {
        id: result.tenant_id,
        name: result.tenant_name,
        slug: result.tenant_slug,
      },
      user: {
        id: result.user_id,
        phone: claims.phone,
        role: result.user_role,
      },
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 3600,
    },
    { status: 201, headers: { 'Cache-Control': 'no-store' } },
  );
}
