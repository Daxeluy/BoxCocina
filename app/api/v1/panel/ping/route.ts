import { UnauthorizedError, withTenant } from '@/lib/auth/withTenant';

export async function GET(request: Request): Promise<Response> {
  try {
    const tenantId = await withTenant(request);
    return Response.json({ tenant_id: tenantId });
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return Response.json(
        { error: 'Unauthorized' },
        { status: 401, headers: { 'WWW-Authenticate': 'Bearer' } },
      );
    }
    throw error;
  }
}
