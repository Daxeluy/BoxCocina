import postgres from 'postgres';

type DatabaseClient = ReturnType<typeof postgres>;

let database: DatabaseClient | undefined;

export function getDatabase(): DatabaseClient {
  const connectionString = process.env.DATABASE_URL;

  if (!connectionString) {
    throw new Error('DATABASE_URL is not configured.');
  }

  if (!database) {
    database = postgres(connectionString, {
      max: 5,
      idle_timeout: 20,
      connect_timeout: 10,
      prepare: false,
    });
  }

  return database;
}
