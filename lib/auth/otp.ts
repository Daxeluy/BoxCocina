import { createHmac, randomInt, timingSafeEqual } from 'node:crypto';
import { getJwtSecretKey } from '@/lib/auth/jwt';
import { getDatabase } from '@/lib/db';

const OTP_LIFETIME_MINUTES = 5;
const OTP_MAX_ATTEMPTS = 5;
const OTP_REQUEST_LIMIT = 5;
const OTP_REQUEST_WINDOW_MINUTES = 15;
const OTP_REQUEST_COOLDOWN_SECONDS = 60;
const E164_PATTERN = /^\+[1-9]\d{7,14}$/;

export class OtpRateLimitError extends Error {
  constructor() {
    super('OTP rate limit reached.');
    this.name = 'OtpRateLimitError';
  }
}

export class OtpDeliveryError extends Error {
  constructor() {
    super('The OTP could not be delivered.');
    this.name = 'OtpDeliveryError';
  }
}

export type OtpVerificationResult = 'verified' | 'invalid' | 'expired' | 'rate_limited';

export function isE164Phone(phone: string): boolean {
  return E164_PATTERN.test(phone);
}

function createOtp(): string {
  return randomInt(0, 1_000_000).toString().padStart(6, '0');
}

function hashOtp(phone: string, otp: string): string {
  return createHmac('sha256', getJwtSecretKey())
    .update(`boxcocina:otp:v1:${phone}:${otp}`)
    .digest('hex');
}

function isMatchingOtp(storedHash: string | null, actualHash: string): boolean {
  if (!storedHash || !/^[0-9a-f]{64}$/i.test(storedHash)) {
    return false;
  }

  const stored = Buffer.from(storedHash, 'hex');
  const actual = Buffer.from(actualHash, 'hex');

  return stored.byteLength === actual.byteLength && timingSafeEqual(stored, actual);
}

async function sendOtpSms(phone: string, otp: string): Promise<void> {
  const accountSid = process.env.TWILIO_ACCOUNT_SID;
  const authToken = process.env.TWILIO_AUTH_TOKEN;
  const fromNumber = process.env.TWILIO_FROM_NUMBER;

  if (!accountSid || !authToken || !fromNumber) {
    throw new OtpDeliveryError();
  }

  const body = new URLSearchParams({
    To: phone,
    From: fromNumber,
    Body: `Tu código de BoxCocina es ${otp}. Vence en ${OTP_LIFETIME_MINUTES} minutos.`,
  });
  const credentials = Buffer.from(`${accountSid}:${authToken}`).toString('base64');
  const response = await fetch(
    `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(accountSid)}/Messages.json`,
    {
      method: 'POST',
      headers: {
        Authorization: `Basic ${credentials}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body,
      cache: 'no-store',
      signal: AbortSignal.timeout(10_000),
    },
  );

  if (!response.ok) {
    throw new OtpDeliveryError();
  }
}

export async function requestOtp(phone: string): Promise<void> {
  if (!isE164Phone(phone)) {
    throw new TypeError('Phone must use E.164 format.');
  }

  const otp = createOtp();
  const otpHash = hashOtp(phone, otp);
  const database = getDatabase();

  const rows = await database`
    INSERT INTO public.onboarding_sessions (
      phone,
      otp_hash,
      expires_at,
      attempts,
      verified_at,
      consumed_at,
      request_count,
      request_window_started_at,
      last_requested_at,
      updated_at
    )
    VALUES (
      ${phone},
      ${otpHash},
      pg_catalog.now() + (${OTP_LIFETIME_MINUTES} * interval '1 minute'),
      0,
      NULL,
      NULL,
      1,
      pg_catalog.now(),
      pg_catalog.now(),
      pg_catalog.now()
    )
    ON CONFLICT (phone) DO UPDATE SET
      otp_hash = EXCLUDED.otp_hash,
      expires_at = EXCLUDED.expires_at,
      attempts = 0,
      verified_at = NULL,
      consumed_at = NULL,
      request_count = CASE
        WHEN onboarding_sessions.request_window_started_at <= pg_catalog.now() - (${OTP_REQUEST_WINDOW_MINUTES} * interval '1 minute')
          THEN 1
        ELSE onboarding_sessions.request_count + 1
      END,
      request_window_started_at = CASE
        WHEN onboarding_sessions.request_window_started_at <= pg_catalog.now() - (${OTP_REQUEST_WINDOW_MINUTES} * interval '1 minute')
          THEN pg_catalog.now()
        ELSE onboarding_sessions.request_window_started_at
      END,
      last_requested_at = pg_catalog.now(),
      updated_at = pg_catalog.now()
    WHERE onboarding_sessions.last_requested_at <= pg_catalog.now() - (${OTP_REQUEST_COOLDOWN_SECONDS} * interval '1 second')
      AND (
        onboarding_sessions.request_window_started_at <= pg_catalog.now() - (${OTP_REQUEST_WINDOW_MINUTES} * interval '1 minute')
        OR onboarding_sessions.request_count < ${OTP_REQUEST_LIMIT}
      )
    RETURNING phone
  `;

  if (rows.length === 0) {
    throw new OtpRateLimitError();
  }

  try {
    await sendOtpSms(phone, otp);
  } catch (error) {
    await database`
      UPDATE public.onboarding_sessions
      SET otp_hash = NULL, expires_at = pg_catalog.now(), updated_at = pg_catalog.now()
      WHERE phone = ${phone} AND otp_hash = ${otpHash} AND verified_at IS NULL
    `;

    if (error instanceof OtpDeliveryError) {
      throw error;
    }

    throw new OtpDeliveryError();
  }
}

export async function verifyOtp(phone: string, otp: string): Promise<OtpVerificationResult> {
  if (!isE164Phone(phone) || !/^\d{6}$/.test(otp)) {
    return 'invalid';
  }

  const database = getDatabase();
  const actualHash = hashOtp(phone, otp);

  return database.begin(async (transaction) => {
    const [session] = await transaction`
      SELECT otp_hash, expires_at, attempts, verified_at, consumed_at
      FROM public.onboarding_sessions
      WHERE phone = ${phone}
      FOR UPDATE
    `;

    if (!session || session.consumed_at || session.verified_at || !session.otp_hash) {
      return 'invalid';
    }

    if (new Date(session.expires_at).getTime() <= Date.now()) {
      return 'expired';
    }

    if (session.attempts >= OTP_MAX_ATTEMPTS) {
      return 'rate_limited';
    }

    if (!isMatchingOtp(session.otp_hash, actualHash)) {
      const attempts = session.attempts + 1;
      await transaction`
        UPDATE public.onboarding_sessions
        SET attempts = ${attempts}, updated_at = pg_catalog.now()
        WHERE phone = ${phone}
      `;
      return attempts >= OTP_MAX_ATTEMPTS ? 'rate_limited' : 'invalid';
    }

    await transaction`
      UPDATE public.onboarding_sessions
      SET otp_hash = NULL, verified_at = pg_catalog.now(), updated_at = pg_catalog.now()
      WHERE phone = ${phone}
    `;

    return 'verified';
  });
}
