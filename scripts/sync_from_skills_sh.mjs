#!/usr/bin/env node
/**
 * Daily Sync Pipeline: Fetches top skills from https://skills.sh/api/skills/all-time/0..5
 * and real security audits from https://skills.sh/api/audits/0..19, updating manifest.json
 * (and catalog.min.json if present) in antigravity-hub/skills without losing curated metadata.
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

function mapRiskLevelToStatus(rawRisk) {
  const level = String(rawRisk || '').toUpperCase().trim();
  if (level === 'SAFE' || level === 'LOW') return { status: 'pass', riskLevel: level === 'SAFE' ? 'NONE' : 'LOW' };
  if (level === 'MEDIUM') return { status: 'warn', riskLevel: 'MEDIUM' };
  if (level === 'HIGH' || level === 'CRITICAL') return { status: 'fail', riskLevel: level };
  return { status: 'unverified', riskLevel: 'NONE' };
}

function mapProviderAudit(providerName, record) {
  if (!record || !record.result) {
    return {
      provider: providerName,
      status: 'unverified',
      riskLevel: 'NONE',
      summary: `No upstream ${providerName} audit available`,
      auditedAt: '',
    };
  }
  const analyzedAt = record.analyzedAt || record.result.analysis_timestamp || '';
  if (providerName === 'Socket') {
    const alertCount = Number(record.result.alertCount ?? (Array.isArray(record.result.alerts) ? record.result.alerts.length : 0));
    if (Number.isNaN(alertCount)) {
      return { provider: providerName, status: 'unverified', riskLevel: 'NONE', summary: 'Socket alert count missing', auditedAt: analyzedAt };
    }
    if (alertCount === 0) {
      return { provider: providerName, status: 'pass', riskLevel: 'LOW', summary: '0 supply-chain alerts detected', auditedAt: analyzedAt };
    }
    const alerts = Array.isArray(record.result.alerts) ? record.result.alerts : [];
    const hasHighOrCritical = alerts.some((a) => /^(high|critical)$/i.test(String(a?.severity || a?.level || '')));
    return {
      provider: providerName,
      status: hasHighOrCritical ? 'fail' : 'warn',
      riskLevel: hasHighOrCritical ? 'HIGH' : 'MEDIUM',
      summary: `${alertCount} supply-chain alert(s) detected`,
      auditedAt: analyzedAt,
    };
  }
  const rawRisk = record.result.overall_risk_level;
  const { status, riskLevel } = mapRiskLevelToStatus(rawRisk);
  const summary =
    record.result.summary ||
    record.result.gemini_analysis?.summary ||
    (status === 'unverified' ? `No ${providerName} risk verdict available` : `Risk level: ${rawRisk}`);
  return {
    provider: providerName,
    status,
    riskLevel,
    summary: String(summary).slice(0, 280),
    auditedAt: analyzedAt,
  };
}

function buildAuditFields(auditRecord) {
  const audits = [
    mapProviderAudit('Gen Agent Trust Hub', auditRecord?.agentTrustHub || null),
    mapProviderAudit('Socket', auditRecord?.socket || null),
    mapProviderAudit('Snyk', auditRecord?.snyk || null),
  ];
  let auditStatus = 'unverified';
  if (audits.some((a) => a.status === 'fail')) auditStatus = 'fail';
  else if (audits.some((a) => a.status === 'warn')) auditStatus = 'warn';
  else if (audits.every((a) => a.status === 'pass')) auditStatus = 'pass';
  return { auditStatus, audits };
}

async function fetchAllAudits() {
  const auditMap = new Map();
  for (let page = 0; page < 20; page++) {
    const url = `https://skills.sh/api/audits/${page}`;
    const res = await fetch(url, {
      headers: { 'User-Agent': 'antigravity-hub-skills-sync/1.0' },
      signal: AbortSignal.timeout(15000),
    });
    if (!res.ok) {
      throw new Error(`skills.sh audits page ${page} returned HTTP ${res.status}`);
    }
    const data = await res.json();
    const items = Array.isArray(data?.skills) ? data.skills : [];
    for (const item of items) {
      const source = String(item.source || '').trim();
      const skillId = String(item.skillId || item.name || '').trim();
      if (source && skillId) {
        auditMap.set(`${source}/${skillId}`, item);
      }
    }
    if (data?.hasMore === false) break;
  }
  return auditMap;
}

async function main() {
  const existing = fs.existsSync(MANIFEST_PATH)
    ? JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'))
    : { schemaVersion: '1.0.0', catalogVersion: '2026.10.15', skills: {} };

  const skillsMap = { ...(existing.skills || {}) };
  const nowIso = new Date().toISOString();
  let fetchedCount = 0;
  let newCount = 0;

  const auditMap = await fetchAllAudits();
  console.log(`[sync_from_skills_sh] Fetched ${auditMap.size} upstream audit records.`);

  for (let page = 0; page < 6; page++) {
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
      const { auditStatus, audits } = buildAuditFields(auditMap.get(id));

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
        auditStatus,
        audits,
        updatedAt: nowIso,
      };

      fetchedCount++;
      if (isNew) newCount++;
    }

    if (!data?.hasMore) break;
  }

  // Ensure every remaining manifest entry carries honest audit fields (never fake pass)
  for (const [id, entry] of Object.entries(skillsMap)) {
    const rec = auditMap.get(id);
    if (rec) {
      const { auditStatus, audits } = buildAuditFields(rec);
      entry.auditStatus = auditStatus;
      entry.audits = audits;
    } else if (!entry.auditStatus || !Array.isArray(entry.audits)) {
      const { auditStatus, audits } = buildAuditFields(null);
      entry.auditStatus = auditStatus;
      entry.audits = audits;
    }
  }

  const nextManifest = {
    schemaVersion: existing.schemaVersion || '1.0.0',
    catalogVersion: nowIso.slice(0, 10).replace(/-/g, '.'),
    updatedAt: nowIso,
    totalSkills: Object.keys(skillsMap).length,
    skills: skillsMap,
  };

  fs.writeFileSync(MANIFEST_PATH, JSON.stringify(nextManifest, null, 2) + '\n', 'utf8');

  const catalogMinPath = path.join(ROOT, 'catalog.min.json');
  if (fs.existsSync(catalogMinPath)) {
    const minItems = JSON.parse(fs.readFileSync(catalogMinPath, 'utf8'));
    if (Array.isArray(minItems)) {
      for (const item of minItems) {
        const meta = skillsMap[item.id];
        if (meta) {
          item.auditStatus = meta.auditStatus;
          item.audits = meta.audits;
        } else {
          const { auditStatus, audits } = buildAuditFields(null);
          item.auditStatus = auditStatus;
          item.audits = audits;
        }
      }
      fs.writeFileSync(catalogMinPath, JSON.stringify(minItems, null, 2) + '\n', 'utf8');
    }
  }

  console.log(
    `[sync_from_skills_sh] Synced ${fetchedCount} upstream entries (${newCount} new). Total in manifest.json: ${nextManifest.totalSkills}`
  );
}

main().catch((err) => {
  console.error('[sync_from_skills_sh] Failed:', err);
  process.exit(1);
});
