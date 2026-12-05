import { OtpDeliveryError, OtpRateLimitError, isE164Phone, requestOtp } from '@/lib/auth/otp';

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

  if (!isRecord(body) || typeof body.phone !== 'string' || !isE164Phone(body.phone)) {
    return Response.json(
      { error: 'phone must be a valid E.164 phone number.' },
      { status: 400 },
    );
  }

  try {
    await requestOtp(body.phone);
  } catch (error) {
    if (error instanceof OtpRateLimitError) {
      return Response.json({ error: 'Too many OTP requests. Try again later.' }, { status: 429 });
    }
    if (error instanceof OtpDeliveryError) {
      return Response.json({ error: 'OTP delivery is temporarily unavailable.' }, { status: 502 });
    }
    throw error;
  }

  return Response.json(
    { message: 'OTP sent.' },
    { headers: { 'Cache-Control': 'no-store' } },
  );
}
