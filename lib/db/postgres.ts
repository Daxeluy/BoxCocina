import postgres from 'postgres';

let _adminSql: ReturnType<typeof postgres> | undefined;
export function getAdminSql(): ReturnType<typeof postgres> {
  if (!_adminSql) {
    const url = process.env.DATABASE_URL;
    if (!url) throw new Error('DATABASE_URL is not configured.');
    _adminSql = postgres(url, { max: 3, idle_timeout: 20, connect_timeout: 10, prepare: false });
  }
  return _adminSql;
}

let _sql: ReturnType<typeof postgres> | undefined;
function getSql(): ReturnType<typeof postgres> {
  if (!_sql) {
    const url = process.env.DATABASE_URL;
    if (!url) throw new Error('DATABASE_URL is not configured.');
    _sql = postgres(url, { max: 10, idle_timeout: 20, connect_timeout: 10, prepare: false });
  }
  return _sql;
}

export async function withTenantTx<T>(
  tenantId: string,
  callback: (tx: ReturnType<typeof postgres>) => Promise<T>,
): Promise<T> {
  const sql = getSql();
  return sql.begin(async (tx) => {
    await tx`SET LOCAL ROLE api_tenant`;
    await tx`SELECT set_config('app.current_tenant_id', ${tenantId}, true)`;
    return callback(tx);
  });
}
