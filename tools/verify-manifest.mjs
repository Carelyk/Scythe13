#!/usr/bin/env node
// Standalone evidence-bundle verifier for pentest-app.
// Requires only Node.js built-ins: no repo, no Bun, no npm packages.
//
// Usage:
//   node verify-manifest.mjs [--json] [--public-key <pemFile>] [bundleDir]
//
// By default the verifier uses verification/public-key.pem inside the bundle
// when present, so a manifest re-signed with a different key is rejected.
// Exit code 0 means signature valid, every listed file matched its sha256 hash,
// hash trees matched, SHA256SUMS matched, and no unlisted files exist.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const SIGNATURE_FIELDS = new Set(['signature', 'signatureAlgorithm', 'keyId', 'publicKeyPem', 'signedAt']);

function canonicalJson(value) {
  if (value === null) return 'null';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('Cannot canonicalize a non-finite number');
    return JSON.stringify(value);
  }
  if (typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item === undefined ? null : item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  throw new Error(`Cannot canonicalize value of type ${typeof value}`);
}

function unsignedPayload(value) {
  const out = {};
  for (const [key, child] of Object.entries(value)) {
    if (!SIGNATURE_FIELDS.has(key)) out[key] = child;
  }
  return out;
}

function keyIdFor(publicKeyPem) {
  return crypto.createHash('sha256').update(publicKeyPem, 'utf8').digest('hex').slice(0, 16);
}

function sha256Buffer(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function sha256File(file) {
  return sha256Buffer(fs.readFileSync(file));
}

function walkFiles(root, dir = root, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    const relative = path.relative(root, full).split(path.sep).join('/');
    if (entry.isDirectory()) walkFiles(root, full, out);
    else if (entry.isFile()) out.push(relative);
  }
  return out;
}

function treeHash(hashes, dir) {
  const prefix = `${dir}/`;
  const lines = Object.entries(hashes)
    .filter(([key]) => key.startsWith(prefix))
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([key, value]) => `${key}:${value}`);
  return sha256Buffer(lines.length > 0 ? `${lines.join('\n')}\n` : '');
}

function verifySignature(manifest, trustedPublicKeyPem) {
  const result = { valid: false, reason: '' };
  if (manifest.signatureAlgorithm !== 'ed25519') {
    result.reason = 'manifest is unsigned or uses an unsupported signature algorithm';
    return result;
  }
  if (typeof manifest.signature !== 'string' || manifest.signature.length === 0) {
    result.reason = 'signature is missing';
    return result;
  }
  if (typeof manifest.publicKeyPem !== 'string' || manifest.publicKeyPem.length === 0) {
    result.reason = 'publicKeyPem is missing';
    return result;
  }
  if (typeof manifest.keyId !== 'string' || manifest.keyId !== keyIdFor(manifest.publicKeyPem)) {
    result.reason = 'keyId does not match publicKeyPem';
    return result;
  }
  if (trustedPublicKeyPem !== undefined) {
    if (manifest.publicKeyPem.trim() !== trustedPublicKeyPem.trim()) {
      result.reason = 'signing key does not match the trusted public key';
      return result;
    }
  }
  try {
    const publicKey = crypto.createPublicKey(manifest.publicKeyPem);
    const payload = canonicalJson(unsignedPayload(manifest));
    const signature = Buffer.from(manifest.signature, 'base64url');
    const ok = crypto.verify(null, Buffer.from(payload, 'utf8'), publicKey, signature);
    if (!ok) {
      result.reason = 'signature does not match the signed manifest payload';
      return result;
    }
    result.valid = true;
    return result;
  } catch (error) {
    result.reason = `signature verification failed: ${error instanceof Error ? error.message : String(error)}`;
    return result;
  }
}

function parseSums(text) {
  const map = new Map();
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const match = /^([0-9a-f]{64})  (.+)$/.exec(line);
    if (!match) return null;
    map.set(match[2], match[1]);
  }
  return map;
}

function main() {
  const args = process.argv.slice(2);
  let json = false;
  let publicKeyFile = '';
  const positional = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index];
    if (arg === '--json') json = true;
    else if (arg === '--public-key') {
      index += 1;
      publicKeyFile = args[index] || '';
    } else if (arg === '--help' || arg === '-h') {
      console.log('Usage: node verify-manifest.mjs [--json] [--public-key <pemFile>] [bundleDir]');
      console.log('Verifies manifest.json Ed25519 signature, SHA256SUMS, every hashed file, hash trees, and unlisted files.');
      process.exit(0);
    } else positional.push(arg);
  }
  const dir = path.resolve(positional[0] || '.');
  const manifestFile = path.join(dir, 'manifest.json');
  const packageKeyFile = path.join(dir, 'verification', 'public-key.pem');
  if (!publicKeyFile && fs.existsSync(packageKeyFile)) publicKeyFile = packageKeyFile;
  const output = {
    bundleDir: dir,
    valid: false,
    signed: false,
    signatureValid: false,
    hashesValid: false,
    treesValid: false,
    sumsValid: false,
    trustAnchor: publicKeyFile ? path.basename(publicKeyFile) : 'manifest-embedded',
    manifestVersion: null,
    appVersion: null,
    keyId: null,
    missing: [],
    mismatched: [],
    unlisted: [],
    treeMismatch: [],
    reason: '',
  };
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestFile, 'utf8'));
  } catch (error) {
    output.reason = `cannot read manifest.json: ${error instanceof Error ? error.message : String(error)}`;
  }
  if (manifest) {
    output.manifestVersion = manifest.manifestVersion ?? null;
    output.appVersion = manifest.appVersion ?? null;
    output.keyId = typeof manifest.keyId === 'string' ? manifest.keyId : null;
    output.signed = manifest.signatureAlgorithm === 'ed25519' && typeof manifest.signature === 'string';
    let trustedPublicKey;
    if (publicKeyFile) {
      try {
        trustedPublicKey = fs.readFileSync(publicKeyFile, 'utf8');
      } catch (error) {
        output.reason = `cannot read public key ${publicKeyFile}: ${error instanceof Error ? error.message : String(error)}`;
      }
    }
    const base = output.reason ? { valid: false, reason: output.reason } : verifySignature(manifest, trustedPublicKey);
    output.signatureValid = base.valid;
    if (!base.valid) {
      output.reason = base.reason;
    } else {
      const hashes = manifest.hashes;
      if (!hashes || typeof hashes !== 'object' || Array.isArray(hashes)) {
        output.reason = 'manifest.hashes is missing';
      } else {
        for (const [relative, expected] of Object.entries(hashes)) {
          const full = path.join(dir, relative);
          if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
            output.missing.push(relative);
            continue;
          }
          if (sha256File(full) !== expected) output.mismatched.push(relative);
        }
        const listed = new Set(Object.keys(hashes));
        for (const relative of walkFiles(dir)) {
          if (relative === 'manifest.json' || listed.has(relative)) continue;
          output.unlisted.push(relative);
        }
        output.hashesValid = output.missing.length === 0 && output.mismatched.length === 0 && output.unlisted.length === 0;

        const trees = manifest.hashTrees;
        output.treeMismatch = [];
        if (trees && typeof trees === 'object' && !Array.isArray(trees)) {
          for (const [treeDir, expected] of Object.entries(trees)) {
            if (treeHash(hashes, treeDir) !== expected) output.treeMismatch.push(treeDir);
          }
        } else if (trees !== undefined) {
          output.treeMismatch.push('invalid-hashTrees');
        }
        output.treesValid = output.treeMismatch.length === 0;

        const sumsFile = path.join(dir, 'SHA256SUMS');
        if (fs.existsSync(sumsFile)) {
          const sums = parseSums(fs.readFileSync(sumsFile, 'utf8'));
          if (!sums) {
            output.sumsValid = false;
          } else {
            const expectedEntries = Object.entries(hashes).filter(([key]) => key !== 'SHA256SUMS');
            output.sumsValid =
              sums.size === expectedEntries.length &&
              expectedEntries.every(([key, value]) => sums.get(key) === value);
          }
        } else {
          output.sumsValid = false;
        }

        output.missing.sort();
        output.mismatched.sort();
        output.unlisted.sort();
        output.valid = output.hashesValid && output.treesValid && output.sumsValid;
        if (!output.valid) {
          if (output.missing.length > 0 || output.mismatched.length > 0) {
            output.reason = 'one or more listed files are missing or do not match their sha256 hash';
          } else if (output.unlisted.length > 0) {
            output.reason = 'bundle folder contains files that are not listed in the signed manifest';
          } else if (!output.treesValid) {
            output.reason = 'one or more hash trees do not match the signed manifest';
          } else {
            output.reason = 'SHA256SUMS does not match the signed manifest hashes';
          }
        }
      }
    }
  }
  if (json) {
    console.log(JSON.stringify(output, null, 2));
  } else {
    console.log(`bundle: ${output.bundleDir}`);
    console.log(`manifest version: ${output.manifestVersion ?? 'unknown'}; app version: ${output.appVersion ?? 'unknown'}`);
    console.log(`signature: ${output.signatureValid ? 'VALID' : 'INVALID'}${output.keyId ? ` (key ${output.keyId})` : ''}; trust anchor: ${output.trustAnchor}`);
    if (!output.signatureValid) console.log(`reason: ${output.reason}`);
    if (output.signatureValid) {
      console.log(`hashes: ${output.hashesValid ? 'VALID' : 'INVALID'} (missing=${output.missing.length}, mismatched=${output.mismatched.length}, unlisted=${output.unlisted.length})`);
      console.log(`hash trees: ${output.treesValid ? 'VALID' : 'INVALID'}; SHA256SUMS: ${output.sumsValid ? 'VALID' : 'INVALID'}`);
      for (const file of output.missing) console.log(`MISSING ${file}`);
      for (const file of output.mismatched) console.log(`MISMATCH ${file}`);
      for (const file of output.unlisted) console.log(`UNLISTED ${file}`);
      for (const tree of output.treeMismatch) console.log(`TREE MISMATCH ${tree}`);
      if (!output.valid) console.log(`reason: ${output.reason}`);
      console.log(output.valid ? 'RESULT: VALID' : 'RESULT: INVALID');
    }
  }
  process.exit(output.valid ? 0 : 1);
}

main();
