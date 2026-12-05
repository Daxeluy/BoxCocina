import { UnauthorizedError, withTenant, withTenantTx } from '@/lib/auth/withTenant';

export const runtime = 'nodejs';

export async function GET(request: Request): Promise<Response> {
  let tenantId: string;
  try {
    tenantId = await withTenant(request);
  } catch (error) {
    if (error instanceof UnauthorizedError) {
      return Response.json(
        { error: 'Unauthorized' },
        { status: 401, headers: { 'WWW-Authenticate': 'Bearer' } },
      );
    }
    throw error;
  }

  const result = await withTenantTx(tenantId, async (tx) => {
    const rows = await tx<{ id: string; name: string }[]>`
      SELECT id, name FROM public.tenants WHERE id = ${tenantId}::uuid
    `;
    return rows[0] ?? null;
  });

  if (!result) {
    return Response.json({ error: 'Tenant not found.' }, { status: 404 });
  }

  return Response.json({ tenant_id: result.id, tenant_name: result.name });
}
