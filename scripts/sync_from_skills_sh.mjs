#!/usr/bin/env node
/**
 * Daily Sync Pipeline: Fetches top skills from https://skills.sh/api/skills/all-time/1..6
 * and updates manifest.json in antigravity-hub/skills without losing existing doc hashes or curated metadata.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const MANIFEST_PATH = path.join(ROOT, 'manifest.json');

const OFFICIAL_MAKERS = new Set([
  'googleworkspace',
  'prisma',
  'cloudflare',
  'firebase',
  'anthropics',
  'vercel-labs',
  'microsoft',
  'expo',
  'openai',
  'larksuite',
  'convex',
  'addyosmani',
  'mattpocock',
  'tailwindlabs',
  'supabase',
  'facebook',
  'meta',
  'shadcn',
  'google-gemini',
]);

function formatCompactCount(n) {
  if (typeof n !== 'number' || Number.isNaN(n)) return String(n ?? '0');
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, '')}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1).replace(/\.0$/, '')}K`;
  return String(n);
}

function beautifyTitle(slug) {
  return slug
    .split(/[-_]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(' ');
}

function inferCategory(slug, source) {
  const s = `${slug} ${source}`.toLowerCase();
  if (/(react|next|tailwind|css|ui|ux|design|figma|frontend)/.test(s)) return 'design';
  if (/(mobile|ios|android|expo|flutter|react-native|swift)/.test(s)) return 'mobile';
  if (/(docker|k8s|kubernetes|aws|cloud|vercel|deploy|ci|terraform)/.test(s)) return 'devops';
  if (/(sql|postgres|prisma|drizzle|db|database|supabase|neon)/.test(s)) return 'data';
  if (/(test|playwright|vitest|jest|qa|cypress|e2e)/.test(s)) return 'testing';
  if (/(seo|marketing|ads|analytics|growth|content)/.test(s)) return 'marketing';
  if (/(bio|chem|protein|pdb|pubmed|arxiv|science|clinical)/.test(s)) return 'science';
  if (/(arch|system|clean|refactor|review|plan)/.test(s)) return 'architecture';
  if (/(agent|workflow|mcp|automation|cli|browser)/.test(s)) return 'automation';
  return 'coding';
}

async function fetchPage(page) {
  const url = `https://skills.sh/api/skills/all-time/${page}`;
  const res = await fetch(url, {
    headers: { 'User-Agent': 'antigravity-hub-skills-sync/1.0' },
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) {
    throw new Error(`skills.sh page ${page} returned HTTP ${res.status}`);
  }
  return res.json();
}

async function main() {
  const existing = fs.existsSync(MANIFEST_PATH)
    ? JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'))
    : { schemaVersion: '1.0.0', catalogVersion: '2026.10.15', skills: {} };

  const skillsMap = { ...(existing.skills || {}) };
  const nowIso = new Date().toISOString();
  let fetchedCount = 0;
  let newCount = 0;

  for (let page = 1; page <= 6; page++) {
    const data = await fetchPage(page);
    const items = Array.isArray(data?.skills) ? data.skills : [];
    if (items.length === 0) break;

    for (const item of items) {
      const source = String(item.source || '').trim();
      const skillId = String(item.skillId || item.name || '').trim();
      if (!source || !skillId) continue;

      const id = `${source}/${skillId}`;
      const owner = source.split('/')[0] || '';
      const prev = skillsMap[id] || {};
      const isNew = !skillsMap[id];

      skillsMap[id] = {
        ...prev,
        id,
        slug: prev.slug || skillId,
        name: prev.name || item.name || skillId,
        title: prev.title || beautifyTitle(skillId),
        category: prev.category || inferCategory(skillId, source),
        author: prev.author || owner,
        version: prev.version || '1.0.0',
        isOfficial: prev.isOfficial ?? OFFICIAL_MAKERS.has(owner.toLowerCase()),
        isVerifiedMaker: prev.isVerifiedMaker ?? OFFICIAL_MAKERS.has(owner.toLowerCase()),
        installs: formatCompactCount(item.installs),
        stars: prev.stars,
        updatedAt: nowIso,
      };

      fetchedCount++;
      if (isNew) newCount++;
    }

    if (!data?.hasMore) break;
  }

  const nextManifest = {
    schemaVersion: existing.schemaVersion || '1.0.0',
    catalogVersion: nowIso.slice(0, 10).replace(/-/g, '.'),
    updatedAt: nowIso,
    totalSkills: Object.keys(skillsMap).length,
    skills: skillsMap,
  };

  fs.writeFileSync(MANIFEST_PATH, JSON.stringify(nextManifest, null, 2) + '\n', 'utf8');
  console.log(
    `[sync_from_skills_sh] Synced ${fetchedCount} upstream entries (${newCount} new). Total in manifest.json: ${nextManifest.totalSkills}`
  );
}

main().catch((err) => {
  console.error('[sync_from_skills_sh] Failed:', err);
  process.exit(1);
});
