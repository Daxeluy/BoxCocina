import { NextResponse, type NextRequest } from 'next/server';
import { JwtVerificationError, verifyJwt } from '@/lib/auth/jwt';
import { getBearerToken } from '@/lib/auth/withTenant';

function unauthorized(): NextResponse {
  return NextResponse.json(
    { error: 'Unauthorized' },
    {
      status: 401,
      headers: { 'WWW-Authenticate': 'Bearer' },
    },
  );
}

export async function middleware(request: NextRequest): Promise<NextResponse> {
  const token = getBearerToken(request);
  if (!token) {
    return unauthorized();
  }

  try {
    const claims = await verifyJwt(token);
    if (claims.purpose !== 'access' || !claims.tenant_id) {
      return unauthorized();
    }
  } catch (error) {
    if (error instanceof JwtVerificationError) {
      return unauthorized();
    }
    throw error;
  }

  return NextResponse.next();
}

export const config = {
  matcher: ['/api/v1/panel/:path*'],
};
