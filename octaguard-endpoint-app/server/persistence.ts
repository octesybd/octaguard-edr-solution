import fs from 'node:fs';
import path from 'node:path';
import type { AuditLogEntry } from '../src/types.ts';

export type PersistenceDriver = 'postgres' | 'sqlite' | 'file' | 'memory';

export interface PersistedStateBlob {
  version: number;
  savedAt: string;
  cleanMode: boolean;
  setupCompleted: boolean;
  organizations: unknown[];
  endpoints: unknown[];
  networkDevices: unknown[];
  vulnerabilities: unknown[];
  usbEvents: unknown[];
  usbSerialRules: unknown[];
  webRules: unknown[];
  threatFeeds: unknown[];
  telemetryEvents: unknown[];
  adminMessages: unknown[];
  auditLogs: AuditLogEntry[];
  enrollmentTokens: unknown[];
  users: unknown[];
  invites: unknown[];
  reportSchedules: unknown[];
  webhooks: unknown[];
  siemTargets: unknown[];
  stixFeeds: unknown[];
  iocs: unknown[];
}

interface PersistenceAdapter {
  driver: PersistenceDriver;
  label: string;
  load(): Promise<PersistedStateBlob | null>;
  save(blob: PersistedStateBlob): Promise<void>;
  close(): Promise<void>;
}

const SAFE_DATA_ROOT = path.resolve(process.cwd(), 'data');

function resolveSafeSqlitePath(rawPath?: string): string {
  const target = rawPath?.trim()
    ? path.resolve(process.cwd(), rawPath.trim())
    : path.join(SAFE_DATA_ROOT, 'octaguard.db');
  const dir = path.dirname(target);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  return target;
}

class MemoryAdapter implements PersistenceAdapter {
  driver: PersistenceDriver = 'memory';
  label = 'In-Memory (ephemeral)';
  async load(): Promise<PersistedStateBlob | null> { return null; }
  async save(): Promise<void> {}
  async close(): Promise<void> {}
}

class JsonFileAdapter implements PersistenceAdapter {
  driver: PersistenceDriver = 'file';
  label: string;
  private filePath: string;

  constructor(filePath: string) {
    this.filePath = filePath;
    this.label = `File (${path.basename(filePath)})`;
    const dir = path.dirname(filePath);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  }

  async load(): Promise<PersistedStateBlob | null> {
    if (!fs.existsSync(this.filePath)) return null;
    try {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      return JSON.parse(raw) as PersistedStateBlob;
    } catch {
      return null;
    }
  }

  async save(blob: PersistedStateBlob): Promise<void> {
    const tmpPath = `${this.filePath}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(blob), 'utf8');
    fs.renameSync(tmpPath, this.filePath);
  }

  async close(): Promise<void> {}
}

class SqliteAdapter implements PersistenceAdapter {
  driver: PersistenceDriver = 'sqlite';
  label: string;
  private db: {
    exec: (sql: string) => void;
    prepare: (sql: string) => {
      get: (...params: unknown[]) => Record<string, unknown> | undefined;
      run: (...params: unknown[]) => unknown;
    };
    close: () => void;
  };

  constructor(
    DatabaseSyncCtor: new (filePath: string) => SqliteAdapter['db'],
    filePath: string,
  ) {
    this.db = new DatabaseSyncCtor(filePath);
    this.label = `SQLite (${path.basename(filePath)})`;
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS octaguard_state (
        key TEXT PRIMARY KEY,
        payload TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS octaguard_audit_log (
        seq INTEGER PRIMARY KEY,
        id TEXT NOT NULL,
        org_id TEXT NOT NULL,
        actor_email TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        row_hash TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
    `);
  }

  async load(): Promise<PersistedStateBlob | null> {
    const row = this.db.prepare('SELECT payload FROM octaguard_state WHERE key = ?').get('primary');
    if (!row || typeof row['payload'] !== 'string') return null;
    try {
      return JSON.parse(row['payload']) as PersistedStateBlob;
    } catch {
      return null;
    }
  }

  async save(blob: PersistedStateBlob): Promise<void> {
    const json = JSON.stringify(blob);
    this.db
      .prepare(
        'INSERT INTO octaguard_state (key, payload, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at',
      )
      .run('primary', json, blob.savedAt);

    // Mirror append-only audit rows for direct SQL querying & compliance backups
    const insertAudit = this.db.prepare(
      'INSERT OR IGNORE INTO octaguard_audit_log (seq, id, org_id, actor_email, action, target, row_hash, payload, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
    );
    for (const entry of blob.auditLogs) {
      insertAudit.run(
        entry.seq,
        entry.id,
        entry.orgId,
        entry.actorEmail,
        entry.action,
        entry.target,
        entry.rowHash,
        JSON.stringify(entry),
        entry.timestamp,
      );
    }
  }

  async close(): Promise<void> {
    this.db.close();
  }
}

class PostgresAdapter implements PersistenceAdapter {
  driver: PersistenceDriver = 'postgres';
  label = 'PostgreSQL';
  private pool: {
    query: (sql: string, values?: unknown[]) => Promise<{ rows: Array<Record<string, unknown>> }>;
    end: () => Promise<void>;
  };
  private schemaReady = false;

  constructor(pool: PostgresAdapter['pool']) {
    this.pool = pool;
  }

  private async ensureSchema(): Promise<void> {
    if (this.schemaReady) return;
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS octaguard_state (
        key TEXT PRIMARY KEY,
        payload JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS octaguard_audit_log (
        seq INTEGER PRIMARY KEY,
        id TEXT NOT NULL,
        org_id TEXT NOT NULL,
        actor_email TEXT NOT NULL,
        action TEXT NOT NULL,
        target TEXT NOT NULL,
        row_hash TEXT NOT NULL,
        payload JSONB NOT NULL,
        created_at TIMESTAMPTZ NOT NULL
      );
    `);
    this.schemaReady = true;
  }

  async load(): Promise<PersistedStateBlob | null> {
    await this.ensureSchema();
    const res = await this.pool.query('SELECT payload FROM octaguard_state WHERE key = $1', ['primary']);
    const raw = res.rows[0]?.['payload'];
    if (!raw) return null;
    if (typeof raw === 'string') return JSON.parse(raw) as PersistedStateBlob;
    return raw as PersistedStateBlob;
  }

  async save(blob: PersistedStateBlob): Promise<void> {
    await this.ensureSchema();
    await this.pool.query(
      'INSERT INTO octaguard_state (key, payload, updated_at) VALUES ($1, $2::jsonb, $3::timestamptz) ON CONFLICT (key) DO UPDATE SET payload = EXCLUDED.payload, updated_at = EXCLUDED.updated_at',
      ['primary', JSON.stringify(blob), blob.savedAt],
    );

    const recentAudit = blob.auditLogs.slice(-50);
    for (const entry of recentAudit) {
      await this.pool.query(
        'INSERT INTO octaguard_audit_log (seq, id, org_id, actor_email, action, target, row_hash, payload, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::timestamptz) ON CONFLICT (seq) DO NOTHING',
        [
          entry.seq,
          entry.id,
          entry.orgId,
          entry.actorEmail,
          entry.action,
          entry.target,
          entry.rowHash,
          JSON.stringify(entry),
          entry.timestamp,
        ],
      );
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}

export async function createPersistenceAdapter(): Promise<PersistenceAdapter> {
  const isTest = process.env['VITEST'] === 'true' || process.env['NODE_ENV'] === 'test';
  const requested = (process.env['PERSISTENCE_DRIVER'] ?? '').trim().toLowerCase();
  const dbUrl = (process.env['DATABASE_URL'] ?? '').trim();

  if (requested === 'memory' || (isTest && !requested && !dbUrl)) {
    return new MemoryAdapter();
  }

  // 1. PostgreSQL (recommended for Docker Compose & multi-user on-prem/cloud)
  if ((requested === 'postgres' || !requested) && /^postgres(ql)?:\/\//i.test(dbUrl)) {
    const pgMod = await import('pg');
    const PoolCtor = pgMod.default?.Pool ?? pgMod.Pool;
    const pool = new PoolCtor({
      connectionString: dbUrl,
      max: 10,
      idleTimeoutMillis: 30_000,
    });
    // Quick connectivity probe
    await pool.query('SELECT 1');
    return new PostgresAdapter(pool);
  }

  // 2. Built-in zero-native-addon SQLite (Node 22+) for single-server on-prem installs
  if (requested === 'sqlite' || requested === '' || requested === 'auto') {
    const dbPath = resolveSafeSqlitePath(process.env['SQLITE_PATH']);
    try {
      const sqliteMod = await import('node:sqlite');
      if (sqliteMod.DatabaseSync) {
        return new SqliteAdapter(sqliteMod.DatabaseSync as never, dbPath);
      }
    } catch {
      // Fall through to atomic JSON file adapter on older Node runtimes
    }
    return new JsonFileAdapter(path.join(SAFE_DATA_ROOT, 'octaguard-store.json'));
  }

  return new JsonFileAdapter(path.join(SAFE_DATA_ROOT, 'octaguard-store.json'));
}
