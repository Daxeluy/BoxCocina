import { randomUUID } from 'node:crypto';
import { signJwt } from '@/lib/auth/jwt';
import { isE164Phone, verifyOtp } from '@/lib/auth/otp';

export const runtime = 'nodejs';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export async function POST(request: Request): Promise<Response> {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: 'Invalid JSON body.' }, { status: 400 });
  }

  if (
    !isRecord(body) ||
    typeof body.phone !== 'string' ||
    !isE164Phone(body.phone) ||
    typeof body.otp !== 'string' ||
    !/^\d{6}$/.test(body.otp)
  ) {
    return Response.json({ error: 'phone and a six-digit otp are required.' }, { status: 400 });
  }

  const result = await verifyOtp(body.phone, body.otp);
  if (result === 'rate_limited') {
    return Response.json({ error: 'Too many OTP attempts. Request a new code later.' }, { status: 429 });
  }
  if (result !== 'verified') {
    return Response.json({ error: 'The OTP is invalid or expired.' }, { status: 400 });
  }

  const token = await signJwt(
    {
      sub: body.phone,
      phone: body.phone,
      purpose: 'onboarding',
      jti: randomUUID(),
    },
    10 * 60,
  );

  return Response.json(
    { access_token: token, token_type: 'Bearer', expires_in: 600 },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
