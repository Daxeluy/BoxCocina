import { JwtVerificationError, verifyJwt } from '@/lib/auth/jwt';
import { withTenantTx } from '@/lib/db/postgres';

export { withTenantTx };

export class UnauthorizedError extends Error {
  constructor() {
    super('A valid tenant access token is required.');
    this.name = 'UnauthorizedError';
  }
}

export function getBearerToken(request: Request): string | null {
  const authorization = request.headers.get('authorization');
  const match = authorization?.match(/^Bearer\s+([^\s]+)$/i);
  return match?.[1] ?? null;
}

export async function withTenant(request: Request): Promise<string> {
  const token = getBearerToken(request);
  if (!token) throw new UnauthorizedError();
  try {
    const claims = await verifyJwt(token);
    if (claims.purpose !== 'access' || !claims.tenant_id) throw new UnauthorizedError();
    return claims.tenant_id;
  } catch (error) {
    if (error instanceof JwtVerificationError) throw new UnauthorizedError();
    throw error;
  }
}
