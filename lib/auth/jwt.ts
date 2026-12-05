import { JOSEError } from 'jose/errors';
import { SignJWT } from 'jose/jwt/sign';
import { jwtVerify } from 'jose/jwt/verify';
import type { JWTPayload } from 'jose';

export type TokenPurpose = 'access' | 'onboarding';

export interface AppJwtClaims extends JWTPayload {
  sub: string;
  purpose: TokenPurpose;
  phone?: string;
  tenant_id?: string;
}

export interface NewJwtClaims {
  sub: string;
  purpose: TokenPurpose;
  phone?: string;
  tenant_id?: string;
  jti?: string;
}

export class JwtConfigurationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JwtConfigurationError';
  }
}

export class JwtVerificationError extends Error {
  constructor() {
    super('The bearer token is invalid or expired.');
    this.name = 'JwtVerificationError';
  }
}

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PHONE_PATTERN = /^\+[1-9]\d{7,14}$/;

export function getJwtSecretKey(): Uint8Array {
  const secret = process.env.JWT_SECRET;

  if (!secret || new TextEncoder().encode(secret).byteLength < 32) {
    throw new JwtConfigurationError('JWT_SECRET must contain at least 32 bytes.');
  }

  return new TextEncoder().encode(secret);
}

export async function signJwt(
  claims: NewJwtClaims,
  expiresInSeconds: number,
): Promise<string> {
  if (!Number.isSafeInteger(expiresInSeconds) || expiresInSeconds <= 0) {
    throw new Error('JWT expiration must be a positive number of seconds.');
  }

  if (claims.phone && !PHONE_PATTERN.test(claims.phone)) {
    throw new Error('JWT phone claim must use E.164 format.');
  }

  if (claims.purpose === 'onboarding') {
    if (claims.phone !== claims.sub || claims.tenant_id) {
      throw new Error('Onboarding tokens must identify a phone and cannot contain a tenant.');
    }
  } else if (!claims.phone || !UUID_PATTERN.test(claims.tenant_id ?? '')) {
    throw new Error('Access tokens require a phone and a valid tenant_id.');
  }

  const token = new SignJWT({
    purpose: claims.purpose,
    ...(claims.phone ? { phone: claims.phone } : {}),
    ...(claims.tenant_id ? { tenant_id: claims.tenant_id } : {}),
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setIssuer('boxcocina')
    .setAudience('boxcocina-api')
    .setSubject(claims.sub)
    .setIssuedAt()
    .setExpirationTime(`${expiresInSeconds}s`);

  if (claims.jti) {
    token.setJti(claims.jti);
  }

  return token.sign(getJwtSecretKey());
}

function isAppJwtClaims(payload: JWTPayload): payload is AppJwtClaims {
  if (
    typeof payload.sub !== 'string' ||
    (payload.purpose !== 'access' && payload.purpose !== 'onboarding')
  ) {
    return false;
  }

  if (payload.phone !== undefined && (typeof payload.phone !== 'string' || !PHONE_PATTERN.test(payload.phone))) {
    return false;
  }

  if (payload.purpose === 'onboarding') {
    return payload.phone === payload.sub && payload.tenant_id === undefined;
  }

  return (
    typeof payload.phone === 'string' &&
    typeof payload.tenant_id === 'string' &&
    UUID_PATTERN.test(payload.tenant_id)
  );
}

export async function verifyJwt(token: string): Promise<AppJwtClaims> {
  let payload: JWTPayload;

  try {
    ({ payload } = await jwtVerify(token, getJwtSecretKey(), {
      algorithms: ['HS256'],
      audience: 'boxcocina-api',
      issuer: 'boxcocina',
    }));
  } catch (error) {
    if (error instanceof JwtConfigurationError) {
      throw error;
    }
    if (error instanceof JOSEError) {
      throw new JwtVerificationError();
    }
    throw error;
  }

  if (!isAppJwtClaims(payload)) {
    throw new JwtVerificationError();
  }

  return payload;
}
