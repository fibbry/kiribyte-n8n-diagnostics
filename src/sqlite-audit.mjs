/**
 * n8n-doctor — Read-Only SQLite WAL Health, Bloat, Integrity & Encryption Key Hygiene Auditor (Item #4).
 * Detects WAL mode directly from SQLite header bytes (zero native addons required),
 * checks -wal bloat, runs optional read-only sqlite3 PRAGMA quick_check, and computes a
 * non-reversible truncated SHA-256 fingerprint of N8N_ENCRYPTION_KEY (never exposes the key!).
 * License: MIT (https://kiribyte.com)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const SQLITE_MAGIC = 'SQLite format 3\0';

export function inspectSqliteHeader(dbFilePath) {
  const fd = fs.openSync(dbFilePath, 'r');
  try {
    const buf = Buffer.alloc(100);
    const bytesRead = fs.readSync(fd, buf, 0, 100, 0);
    if (bytesRead < 24) {
      return { validSqliteHeader: false, walModeActive: false, pageSize: null };
    }
    const magic = buf.subarray(0, 16).toString('utf8');
    if (magic !== SQLITE_MAGIC) {
      return { validSqliteHeader: false, walModeActive: false, pageSize: null };
    }
    const rawPageSize = buf.readUInt16BE(16);
    const pageSize = rawPageSize === 1 ? 65536 : rawPageSize;
    const writeVersion = buf[18];
    const readVersion = buf[19];
    // SQLite file format spec: byte 18 & 19 == 2 indicates WAL journal mode
    const walModeActive = writeVersion === 2 || readVersion === 2;
    return { validSqliteHeader: true, walModeActive, pageSize, writeVersion, readVersion };
  } finally {
    fs.closeSync(fd);
  }
}

export function fingerprintEncryptionKey(rawKey) {
  if (!rawKey || !String(rawKey).trim()) return null;
  const full = crypto.createHash('sha256').update(String(rawKey).trim(), 'utf8').digest('hex');
  return `sha256:${full.slice(0, 16)}`;
}

function tryReadonlyQuickCheck(dbFilePath) {
  try {
    const uri = `file:${dbFilePath.replace(/\\/g, '/')}?mode=ro`;
    const out = execFileSync('sqlite3', [uri, 'PRAGMA quick_check;'], {
      encoding: 'utf8',
      timeout: 15000,
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    return { ran: true, ok: out.toLowerCase() === 'ok', result: out };
  } catch (err) {
    if (err?.code === 'ENOENT') {
      return { ran: false, ok: null, result: 'sqlite3 CLI not installed on host (header & WAL audit still completed)' };
    }
    return { ran: true, ok: false, result: String(err?.stderr || err?.message || err).trim().slice(0, 200) };
  }
}

export function auditSqlite({
  dataDir = null,
  dbPath = null,
  envEncryptionKey = null,
  warnDbMb = 500,
  criticalDbMb = 2000,
  warnWalMb = 100,
  runIntegrityCheck = true,
} = {}) {
  const resolvedDb = dbPath
    ? path.resolve(dbPath)
    : dataDir
      ? path.join(path.resolve(dataDir), 'database.sqlite')
      : null;

  if (!resolvedDb) {
    throw new Error('MISSING_DB_PATH: Provide --data-dir <n8n_dir> or --db <path/to/database.sqlite>');
  }
  if (!fs.existsSync(resolvedDb)) {
    throw new Error(`SQLITE_DB_NOT_FOUND: ${resolvedDb}`);
  }

  const resolvedDir = dataDir ? path.resolve(dataDir) : path.dirname(resolvedDb);
  const walPath = `${resolvedDb}-wal`;
  const shmPath = `${resolvedDb}-shm`;

  const dbBytes = fs.statSync(resolvedDb).size;
  const walBytes = fs.existsSync(walPath) ? fs.statSync(walPath).size : 0;
  const shmBytes = fs.existsSync(shmPath) ? fs.statSync(shmPath).size : 0;
  const dbMb = Number((dbBytes / (1024 * 1024)).toFixed(2));
  const walMb = Number((walBytes / (1024 * 1024)).toFixed(2));

  const header = inspectSqliteHeader(resolvedDb);
  const findings = [];
  const add = (id, severity, message, fix) => findings.push({ id, severity, message, fix });

  if (!header.validSqliteHeader) {
    add('INVALID_SQLITE_HEADER', 'CRITICAL', 'File does not start with a valid SQLite format 3 header.', 'Stop n8n and inspect database corruption or wrong file path.');
  }

  const walActive = header.walModeActive || walBytes > 0;
  if (walActive) {
    add(
      'WAL_RAW_BACKUP_RISK',
      'WARN',
      `SQLite WAL mode is active (main=${dbMb} MB, -wal=${walMb} MB). Raw cp/tar backups on a live WAL database can silently corrupt restores.`,
      'Always snapshot via atomic sqlite3 "$DB" ".backup /tmp/safe.sqlite" before archiving/encrypting.'
    );
  }

  if (walMb >= warnWalMb || (dbBytes > 0 && walBytes / dbBytes > 0.35 && walMb >= 10)) {
    add(
      'WAL_BLOAT',
      'WARN',
      `SQLite WAL file is unusually large (${walMb} MB vs main ${dbMb} MB).`,
      'Check for long-running readers/stuck executions preventing WAL checkpoints, and schedule controlled maintenance.'
    );
  }

  if (dbMb >= criticalDbMb) {
    add(
      'DB_SIZE_CRITICAL',
      'CRITICAL',
      `SQLite database is very large (${dbMb} MB >= ${criticalDbMb} MB).`,
      'Enable EXECUTIONS_DATA_PRUNE=true, shorten EXECUTIONS_DATA_MAX_AGE, and consider migrating heavy workloads to PostgreSQL.'
    );
  } else if (dbMb >= warnDbMb) {
    add(
      'DB_SIZE_WARN',
      'WARN',
      `SQLite database is growing large (${dbMb} MB >= ${warnDbMb} MB).`,
      'Enable EXECUTIONS_DATA_PRUNE=true and DB_SQLITE_VACUUM_ON_STARTUP=true.'
    );
  }

  const quickCheck = header.validSqliteHeader && runIntegrityCheck ? tryReadonlyQuickCheck(resolvedDb) : { ran: false, ok: null, result: 'skipped' };
  if (quickCheck.ran && quickCheck.ok === false) {
    add('SQLITE_INTEGRITY_FAILED', 'CRITICAL', `PRAGMA quick_check failed: ${quickCheck.result}`, 'Stop n8n immediately and run offline sqlite3 .recover against a copy.');
  }

  // Check encryption key fingerprint consistency between <dataDir>/config and envEncryptionKey (never exposing raw key)
  const configPath = path.join(resolvedDir, 'config');
  let configKeyFingerprint = null;
  if (fs.existsSync(configPath)) {
    try {
      const cfg = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      if (cfg.encryptionKey) {
        configKeyFingerprint = fingerprintEncryptionKey(cfg.encryptionKey);
      }
    } catch {
      add('CONFIG_PARSE_WARN', 'WARN', 'Could not parse n8n config JSON in data directory.', 'Inspect file permissions/format manually.');
    }
  }
  const envKeyFingerprint = fingerprintEncryptionKey(envEncryptionKey);

  if (configKeyFingerprint && envKeyFingerprint && configKeyFingerprint !== envKeyFingerprint) {
    add(
      'ENCRYPTION_KEY_MISMATCH',
      'CRITICAL',
      `Env N8N_ENCRYPTION_KEY (${envKeyFingerprint}) does NOT match data-dir config key (${configKeyFingerprint})!`,
      'Restoring or booting with a mismatched encryption key silently breaks all saved credentials. Align keys before starting n8n.'
    );
  } else if (configKeyFingerprint && !envKeyFingerprint) {
    add(
      'ENCRYPTION_KEY_CONFIG_ONLY',
      'WARN',
      `Encryption key found only inside data-dir config (${configKeyFingerprint}).`,
      'Back up your N8N_ENCRYPTION_KEY securely outside the server volume (password manager / encrypted vault).'
    );
  }

  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const warnCount = findings.filter((f) => f.severity === 'WARN').length;

  return {
    ok: criticalCount === 0,
    databasePath: resolvedDb,
    header,
    walActive,
    sizes: { dbBytes, dbMb, walBytes, walMb, shmBytes },
    quickCheck,
    encryptionKeyFingerprints: {
      dataDirConfig: configKeyFingerprint,
      environment: envKeyFingerprint,
      matched: configKeyFingerprint && envKeyFingerprint ? configKeyFingerprint === envKeyFingerprint : null,
    },
    criticalCount,
    warnCount,
    findings,
    checkedAt: new Date().toISOString(),
  };
}
