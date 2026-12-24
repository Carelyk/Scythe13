import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const SIGNATURE_ALGORITHM = 'ed25519';
export const SIGNING_KEY_FILE = 'signing-key.json';
export const TRUST_STORE_FILE = 'trust-store.json';
export const KEYS_DIR_NAME = 'keys';

// Verbatim threat-model sentence required in the report Limitations section.
export const SIGNATURE_THREAT_MODEL =
  'This signature only proves that files did not change since signing; it does not prove that the same user could not re-sign them, because the private key sits in a user-writable directory.';

export interface SigningKey {
  algorithm: 'ed25519';
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
  createdAt: string;
}

export interface TrustedKey {
  keyId: string;
  publicKeyPem: string;
  createdAt: string;
  retiredAt?: string;
}

export interface TrustStore {
  schemaVersion: 1;
  keys: TrustedKey[];
}

export interface SignedEnvelopeFields {
  signatureAlgorithm: string;
  keyId: string;
  publicKeyPem: string;
  signature: string;
  signedAt?: string;
}

export const SIGNATURE_FIELDS = ['signature', 'signatureAlgorithm', 'keyId', 'publicKeyPem', 'signedAt'] as const;

export function defaultStateDir(): string {
  const configured = process.env.PENTEST_APP_STATE_DIR?.trim();
  if (configured) return path.resolve(configured);
  return path.join(process.env.LOCALAPPDATA || process.env.APPDATA || os.homedir(), 'pentest-app');
}

export function keysDir(stateDir = defaultStateDir()): string {
  return path.join(stateDir, KEYS_DIR_NAME);
}

export function signingKeyPath(stateDir = defaultStateDir()): string {
  return path.join(keysDir(stateDir), SIGNING_KEY_FILE);
}

export function trustStorePath(stateDir = defaultStateDir()): string {
  return path.join(keysDir(stateDir), TRUST_STORE_FILE);
}

export function keyIdFor(publicKeyPem: string): string {
  return crypto.createHash('sha256').update(publicKeyPem, 'utf8').digest('hex').slice(0, 16);
}

function writePrivateFile(file: string, body: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const temp = `${file}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  fs.writeFileSync(temp, body, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(temp, file);
  try {
    fs.chmodSync(file, 0o600);
  } catch {
    // Best effort on platforms where chmod is not meaningful.
  }
}

function readTrustStore(stateDir: string): TrustStore {
  const file = trustStorePath(stateDir);
  if (!fs.existsSync(file)) return { schemaVersion: 1, keys: [] };
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<TrustStore>;
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.keys)) {
      return { schemaVersion: 1, keys: [] };
    }
    const keys: TrustedKey[] = [];
    for (const entry of parsed.keys) {
      if (!entry || typeof entry !== 'object') continue;
      if (typeof entry.keyId !== 'string' || typeof entry.publicKeyPem !== 'string' || typeof entry.createdAt !== 'string') continue;
      keys.push({
        keyId: entry.keyId,
        publicKeyPem: entry.publicKeyPem,
        createdAt: entry.createdAt,
        ...(typeof entry.retiredAt === 'string' ? { retiredAt: entry.retiredAt } : {}),
      });
    }
    return { schemaVersion: 1, keys };
  } catch {
    return { schemaVersion: 1, keys: [] };
  }
}

function writeTrustStore(stateDir: string, store: TrustStore): void {
  writePrivateFile(trustStorePath(stateDir), `${JSON.stringify(store, null, 2)}\n`);
}

function trustKey(stateDir: string, key: { keyId: string; publicKeyPem: string; createdAt: string }): void {
  const store = readTrustStore(stateDir);
  const existing = store.keys.find((entry) => entry.keyId === key.keyId);
  if (existing) return;
  store.keys.push({ keyId: key.keyId, publicKeyPem: key.publicKeyPem, createdAt: key.createdAt });
  writeTrustStore(stateDir, store);
}

function validateKeyFile(raw: unknown): SigningKey {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('signing key file is not an object');
  const data = raw as Partial<SigningKey>;
  if (data.algorithm !== SIGNATURE_ALGORITHM) throw new Error('signing key algorithm must be ed25519');
  if (typeof data.publicKeyPem !== 'string' || typeof data.privateKeyPem !== 'string') {
    throw new Error('signing key file is missing PEM material');
  }
  const derivedPublic = crypto.createPublicKey(data.privateKeyPem).export({ type: 'spki', format: 'pem' }).toString();
  if (derivedPublic !== data.publicKeyPem) throw new Error('signing key public and private halves do not match');
  const keyId = keyIdFor(data.publicKeyPem);
  if (typeof data.keyId === 'string' && data.keyId && data.keyId !== keyId) {
    throw new Error('signing key keyId does not match its public key');
  }
  return {
    algorithm: 'ed25519',
    keyId,
    publicKeyPem: data.publicKeyPem,
    privateKeyPem: data.privateKeyPem,
    createdAt: typeof data.createdAt === 'string' && data.createdAt ? data.createdAt : new Date().toISOString(),
  };
}

function createSigningKey(now = new Date()): SigningKey {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  return {
    algorithm: 'ed25519',
    keyId: keyIdFor(publicKeyPem),
    publicKeyPem,
    privateKeyPem,
    createdAt: now.toISOString(),
  };
}

// Reads the active private key without creating one. Returns null when the
// private key is missing (for example after key loss): new jobs stay unsigned
// until an explicit create/rotate call installs a new key, while old manifests
// remain verifiable with their trusted public key.
export function loadSigningKey(stateDir = defaultStateDir()): SigningKey | null {
  const file = signingKeyPath(stateDir);
  if (!fs.existsSync(file)) return null;
  const key = validateKeyFile(JSON.parse(fs.readFileSync(file, 'utf8')) as unknown);
  trustKey(stateDir, key);
  return key;
}

function writeSigningKey(stateDir: string, key: SigningKey): void {
  writePrivateFile(signingKeyPath(stateDir), `${JSON.stringify(key, null, 2)}\n`);
}

// Creates the first key on a brand-new state directory. If a trust store
// already records keys but the private key file is gone, the key is treated as
// lost and nothing is created automatically.
export function openSigningKey(stateDir = defaultStateDir(), now = new Date()): SigningKey | null {
  const loaded = loadSigningKey(stateDir);
  if (loaded) return loaded;
  const store = readTrustStore(stateDir);
  if (store.keys.length > 0) return null;
  const key = createSigningKey(now);
  writeSigningKey(stateDir, key);
  trustKey(stateDir, key);
  return key;
}

// Explicit key creation after key loss or on first setup. Existing trusted
// public keys are kept in the trust store so old manifests stay verifiable.
export function createSigningKeyIfMissing(stateDir = defaultStateDir(), now = new Date()): SigningKey {
  const existing = loadSigningKey(stateDir);
  if (existing) return existing;
  const key = createSigningKey(now);
  writeSigningKey(stateDir, key);
  trustKey(stateDir, key);
  return key;
}

// Rotation always creates a new keyId. The previous public key remains in the
// trust store with retiredAt set; old reports are never re-signed with the new
// key by this operation.
export function rotateSigningKey(stateDir = defaultStateDir(), now = new Date()): SigningKey {
  const nowIso = now.toISOString();
  const previous = loadSigningKey(stateDir);
  const store = readTrustStore(stateDir);
  if (previous) {
    const entry = store.keys.find((item) => item.keyId === previous.keyId);
    if (entry && !entry.retiredAt) entry.retiredAt = nowIso;
    if (!entry) store.keys.push({ keyId: previous.keyId, publicKeyPem: previous.publicKeyPem, createdAt: previous.createdAt, retiredAt: nowIso });
    writeTrustStore(stateDir, store);
  }
  const key = createSigningKey(now);
  writeSigningKey(stateDir, key);
  trustKey(stateDir, key);
  return key;
}

export function listTrustedKeys(stateDir = defaultStateDir()): TrustedKey[] {
  return readTrustStore(stateDir).keys.map((entry) => ({ ...entry }));
}

export function findTrustedKey(stateDir: string, keyId: string): TrustedKey | undefined {
  return readTrustStore(stateDir).keys.find((entry) => entry.keyId === keyId);
}

// Backwards-compatible alias used by tests and older callers.
export function loadOrCreateSigningKey(stateDir = defaultStateDir()): SigningKey {
  const key = openSigningKey(stateDir);
  if (!key) {
    throw new Error('signing key is missing and trusted keys already exist; create or rotate a key explicitly');
  }
  return key;
}

export function signerFromKey(key: SigningKey): crypto.KeyObject {
  return crypto.createPrivateKey(key.privateKeyPem);
}

// Deterministic canonical JSON: object keys sorted recursively, no extra
// whitespace, arrays kept in order, undefined values omitted.
export function canonicalJson(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('Cannot canonicalize a non-finite number');
    return JSON.stringify(value);
  }
  if (typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(',')}]`;
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).filter((key) => record[key] !== undefined).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`;
  }
  throw new Error(`Cannot canonicalize value of type ${typeof value}`);
}

export function unsignedPayload<T extends Record<string, unknown>>(value: T): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, child] of Object.entries(value)) {
    if ((SIGNATURE_FIELDS as readonly string[]).includes(key)) continue;
    out[key] = child;
  }
  return out;
}

export function signObject<T extends Record<string, unknown>>(value: T, key: SigningKey, signedAt?: string): T & SignedEnvelopeFields {
  const payload = canonicalJson(unsignedPayload(value));
  const signature = crypto.sign(null, Buffer.from(payload, 'utf8'), signerFromKey(key)).toString('base64url');
  return {
    ...value,
    signatureAlgorithm: SIGNATURE_ALGORITHM,
    keyId: key.keyId,
    publicKeyPem: key.publicKeyPem,
    signature,
    ...(signedAt ? { signedAt } : {}),
  };
}

export interface VerifyResult {
  valid: boolean;
  reason?: string;
  keyId?: string;
}

// Verifies a signed object against the public key embedded in it, and
// optionally against an external trust anchor (verification package public
// key or trust store entry). The expected key id is always derived from the
// trusted public key, so re-signing with a different key is rejected.
export function verifySignedObject(value: unknown, trustedPublicKeyPem?: string): VerifyResult {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return { valid: false, reason: 'signed object is not a JSON object' };
  const record = value as Record<string, unknown>;
  if (record.signatureAlgorithm !== SIGNATURE_ALGORITHM) {
    return { valid: false, reason: 'manifest or record is unsigned or uses an unsupported signature algorithm' };
  }
  if (typeof record.signature !== 'string' || record.signature.length === 0) return { valid: false, reason: 'signature is missing' };
  if (typeof record.publicKeyPem !== 'string' || record.publicKeyPem.length === 0) return { valid: false, reason: 'publicKeyPem is missing' };
  if (typeof record.keyId !== 'string' || record.keyId !== keyIdFor(record.publicKeyPem)) {
    return { valid: false, reason: 'keyId does not match publicKeyPem' };
  }
  if (trustedPublicKeyPem !== undefined) {
    if (typeof trustedPublicKeyPem !== 'string' || trustedPublicKeyPem.length === 0) {
      return { valid: false, reason: 'trusted public key is missing' };
    }
    if (trustedPublicKeyPem.trim() !== record.publicKeyPem.trim()) {
      return { valid: false, reason: 'signing key does not match the trusted public key' };
    }
  }
  let signature: Buffer;
  try {
    signature = Buffer.from(record.signature, 'base64url');
  } catch {
    return { valid: false, reason: 'signature is not valid base64url' };
  }
  try {
    const publicKey = crypto.createPublicKey(record.publicKeyPem);
    const payload = canonicalJson(unsignedPayload(record));
    const ok = crypto.verify(null, Buffer.from(payload, 'utf8'), publicKey, signature);
    return ok ? { valid: true, keyId: record.keyId } : { valid: false, reason: 'signature does not match the signed payload' };
  } catch (error) {
    return { valid: false, reason: `signature verification failed: ${error instanceof Error ? error.message : String(error)}` };
  }
}
