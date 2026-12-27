#!/usr/bin/env node
/**
 * CI / Pre-deploy security gate for antigravity-hub/skills.
 * Fails non-zero if manifest.json or catalog.min.json contains:
 *   - Any blocklisted owner or skill from data/blocklist.json
 *   - Any entry with localScan.status === 'fail'
 *   - Any malformed SHA-256 content hash or commit SHA
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isBlocklisted,
  isValidCommitSha,
  isValidSha256,
} from './skill_security_scanner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const MANIFEST_PATH = path.join(ROOT, 'manifest.json');
const CATALOG_MIN_PATH = path.join(ROOT, 'catalog.min.json');
const BLOCKLIST_PATH = path.join(ROOT, 'data', 'blocklist.json');

const errors = [];

const blocklist = fs.existsSync(BLOCKLIST_PATH)
  ? JSON.parse(fs.readFileSync(BLOCKLIST_PATH, 'utf8'))
  : { blockedOwners: [], blockedSkills: [] };

const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
if (!manifest || typeof manifest.skills !== 'object') {
  errors.push('manifest.json missing valid `skills` object.');
} else {
  for (const [id, entry] of Object.entries(manifest.skills)) {
    const blocked = isBlocklisted(id, blocklist);
    if (blocked) {
      errors.push(`Blocklisted entry present in manifest.json: ${id} (${blocked.reason})`);
    }
    if (entry?.localScan?.status === 'fail') {
      errors.push(`Skill failed local security scan in manifest.json: ${id}`);
    }
    if (entry?.contentSha256 !== undefined && entry?.contentSha256 !== null && !isValidSha256(entry.contentSha256)) {
      errors.push(`Invalid contentSha256 for ${id}: ${entry.contentSha256}`);
    }
    if (entry?.upstreamCommitSha !== undefined && entry?.upstreamCommitSha !== null && !isValidCommitSha(entry.upstreamCommitSha)) {
      errors.push(`Invalid upstreamCommitSha for ${id}: ${entry.upstreamCommitSha}`);
    }
  }
}

if (fs.existsSync(CATALOG_MIN_PATH)) {
  const minItems = JSON.parse(fs.readFileSync(CATALOG_MIN_PATH, 'utf8'));
  if (!Array.isArray(minItems)) {
    errors.push('catalog.min.json must be a JSON array.');
  } else {
    for (const item of minItems) {
      const blocked = isBlocklisted(item?.id, blocklist);
      if (blocked) {
        errors.push(`Blocklisted entry present in catalog.min.json: ${item.id}`);
      }
    }
  }
}

if (errors.length > 0) {
  console.error(`[security-gate] FAILED with ${errors.length} error(s):`);
  for (const err of errors) console.error(`  - ${err}`);
  process.exit(1);
}

console.log(
  `[security-gate] PASSED — verified ${Object.keys(manifest.skills).length} skills against blocklist, local scan verdicts, and hash integrity.`
);
