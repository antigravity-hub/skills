#!/usr/bin/env node
/**
 * Daily Sync Pipeline: Fetches top skills from https://skills.sh/api/skills/all-time/0..5
 * and real security audits from https://skills.sh/api/audits/0..19, with 4 supply-chain locks:
 *   1. Blocklist gate (data/blocklist.json)
 *   2. Static SKILL.md security scanner (scripts/skill_security_scanner.mjs)
 *   3. Upstream commit SHA pinning + SHA-256 content integrity hash
 *   4. Quarantine isolation (quarantine.json) + PR circuit breaker on anomalies
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  isBlocklisted,
  mergeAuditStatus,
  scanSkillContent,
} from './skill_security_scanner.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const MANIFEST_PATH = path.join(ROOT, 'manifest.json');
const QUARANTINE_PATH = path.join(ROOT, 'quarantine.json');
const BLOCKLIST_PATH = path.join(ROOT, 'data', 'blocklist.json');
const NEW_ACTIVE_REVIEW_THRESHOLD = 20;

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

function readJsonIfExists(filePath, fallback) {
  if (!fs.existsSync(filePath)) return fallback;
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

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

function buildGitHubHeaders(extra = {}) {
  const headers = {
    'User-Agent': 'antigravity-hub-skills-sync/2.0',
    ...extra,
  };
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

async function fetchPage(page) {
  const url = `https://skills.sh/api/skills/all-time/${page}`;
  const res = await fetch(url, {
    headers: { 'User-Agent': 'antigravity-hub-skills-sync/2.0' },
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

function stripYamlQuotes(value) {
  const trimmed = String(value || '').trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

function parseFrontmatterVersion(markdown) {
  const clean = String(markdown || '').replace(/^\uFEFF/, '');
  const lines = clean.split(/\r?\n/);
  let i = 0;
  while (i < lines.length && lines[i].trim() === '') i++;
  if (i >= lines.length || lines[i].trim() !== '---') return null;
  i++;

  let topLevelVersion = null;
  let metadataVersion = null;
  let inMetadata = false;

  for (; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (trimmed === '---') break;
    if (!trimmed || trimmed.startsWith('#')) continue;

    const indent = raw.match(/^[ \t]*/)?.[0].length ?? 0;
    if (indent === 0) {
      inMetadata = /^metadata\s*:/i.test(trimmed);
      const match = trimmed.match(/^version\s*:\s*(.+)$/i);
      if (match) {
        const val = stripYamlQuotes(match[1]);
        if (val) topLevelVersion = val;
      }
    } else if (inMetadata) {
      const match = trimmed.match(/^version\s*:\s*(.+)$/i);
      if (match) {
        const val = stripYamlQuotes(match[1]);
        if (val) metadataVersion = val;
      }
    }
  }

  return topLevelVersion || metadataVersion || null;
}

const commitShaCache = new Map();

async function resolveBranchCommitSha(source, branch) {
  const key = `${source}@${branch}`;
  if (commitShaCache.has(key)) return commitShaCache.get(key);
  try {
    const res = await fetch(`https://api.github.com/repos/${source}/commits/${branch}`, {
      headers: buildGitHubHeaders({ Accept: 'application/vnd.github.sha' }),
      signal: AbortSignal.timeout(8000),
    });
    if (res.ok) {
      const sha = (await res.text()).trim();
      if (/^[a-f0-9]{40}$/i.test(sha)) {
        commitShaCache.set(key, sha);
        return sha;
      }
    }
  } catch {
    // Graceful fallback to branch ref if GitHub API is rate-limited/unreachable
  }
  commitShaCache.set(key, null);
  return null;
}

async function fetchAndInspectUpstreamSkill(source, slug) {
  const branches = ['main', 'master'];
  const relPaths = [
    `skills/${slug}/SKILL.md`,
    `${slug}/SKILL.md`,
    `.claude/skills/${slug}/SKILL.md`,
    'SKILL.md',
  ];

  for (const branch of branches) {
    const commitSha = await resolveBranchCommitSha(source, branch);
    const ref = commitSha || branch;

    for (const relPath of relPaths) {
      const url = `https://raw.githubusercontent.com/${source}/${ref}/${relPath}`;
      try {
        const res = await fetch(url, {
          headers: { 'User-Agent': 'antigravity-hub-skills-sync/2.0' },
          signal: AbortSignal.timeout(8000),
        });
        if (res.ok) {
          const text = await res.text();
          const scan = scanSkillContent(text);
          return {
            fetched: true,
            version: parseFrontmatterVersion(text),
            commitSha,
            pinnedRawManifestUrl: commitSha ? url : null,
            scan,
          };
        }
        if (res.status === 429 || res.status >= 500) {
          return { fetched: false };
        }
      } catch {
        return { fetched: false };
      }
    }
  }

  return { fetched: false };
}

async function runWithConcurrency(items, concurrency, worker) {
  let index = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (index < items.length) {
      const current = index++;
      await worker(items[current]);
    }
  });
  await Promise.all(runners);
}

async function fetchAllAudits() {
  const auditMap = new Map();
  for (let page = 0; page < 20; page++) {
    const url = `https://skills.sh/api/audits/${page}`;
    const res = await fetch(url, {
      headers: { 'User-Agent': 'antigravity-hub-skills-sync/2.0' },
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

function writeGithubOutputs(summary) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (!outputPath) return;
  const lines = [
    `new_active_count=${summary.newActiveCount}`,
    `quarantined_count=${summary.quarantinedCount}`,
    `blocked_count=${summary.blockedCount}`,
    `requires_review=${summary.requiresReview ? 'true' : 'false'}`,
  ];
  fs.appendFileSync(outputPath, lines.join('\n') + '\n', 'utf8');
}

async function main() {
  const existing = readJsonIfExists(MANIFEST_PATH, {
    schemaVersion: '1.0.0',
    catalogVersion: '2026.10.15',
    skills: {},
  });
  const blocklist = readJsonIfExists(BLOCKLIST_PATH, {
    blockedOwners: [],
    blockedSkills: [],
  });
  const quarantine = readJsonIfExists(QUARANTINE_PATH, {
    schemaVersion: '1.0.0',
    updatedAt: null,
    skills: {},
  });

  const skillsMap = { ...(existing.skills || {}) };
  const quarantineMap = { ...(quarantine.skills || {}) };
  const nowIso = new Date().toISOString();
  let fetchedCount = 0;
  let newActiveCount = 0;
  let newQuarantinedCount = 0;
  let blockedCount = 0;

  const auditMap = await fetchAllAudits();
  console.log(`[sync_from_skills_sh] Fetched ${auditMap.size} upstream audit records.`);

  const newIds = new Set();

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
      const blocked = isBlocklisted(id, blocklist);

      if (blocked) {
        blockedCount++;
        if (skillsMap[id]) delete skillsMap[id];
        quarantineMap[id] = {
          id,
          reason: `blocklist_${blocked.type}`,
          detail: blocked.reason,
          installs: formatCompactCount(item.installs),
          quarantinedAt: nowIso,
        };
        continue;
      }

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
        version: prev.versionCheckedAt ? (prev.version ?? null) : null,
        isOfficial: prev.isOfficial ?? OFFICIAL_MAKERS.has(owner.toLowerCase()),
        isVerifiedMaker: prev.isVerifiedMaker ?? OFFICIAL_MAKERS.has(owner.toLowerCase()),
        installs: formatCompactCount(item.installs),
        stars: prev.stars,
        auditStatus,
        audits,
        updatedAt: nowIso,
      };

      fetchedCount++;
      if (isNew) {
        newIds.add(id);
        newActiveCount++;
      }
    }

    if (!data?.hasMore) break;
  }

  // Always inspect newly added skills + refresh stale entries (7-day cache)
  const skipVersions = process.argv.includes('--skip-versions');
  const limitArg = process.argv.find((a) => a.startsWith('--version-limit='));
  const versionLimit = limitArg ? Math.max(0, Number(limitArg.split('=')[1]) || 0) : Infinity;
  const maxAgeMs = 7 * 24 * 60 * 60 * 1000;
  const nowMs = Date.now();

  if (!skipVersions) {
    const candidates = Object.entries(skillsMap)
      .filter(([id, entry]) => {
        if (id.startsWith('site/')) return false;
        const parts = id.split('/');
        if (parts.length < 3) return false;
        if (newIds.has(id)) return true; // Never skip scanning brand-new skills
        if (!entry.localScan) return true; // Scan legacy entries that lack local scan metadata
        if (entry.versionCheckedAt) {
          const age = nowMs - Date.parse(entry.versionCheckedAt);
          if (!Number.isNaN(age) && age < maxAgeMs) return false;
        }
        return true;
      })
      .slice(0, versionLimit);

    let checked = 0;
    let foundVersions = 0;
    let pinnedCount = 0;

    await runWithConcurrency(candidates, 12, async ([id, entry]) => {
      const parts = id.split('/');
      const source = `${parts[0]}/${parts[1]}`;
      const slug = entry.slug || parts.slice(2).join('/');
      const result = await fetchAndInspectUpstreamSkill(source, slug);
      checked++;

      if (!result.fetched) {
        if (!entry.versionCheckedAt) entry.version = null;
        entry.versionCheckedAt = nowIso;
        return;
      }

      entry.version = result.version;
      if (result.version) foundVersions++;
      if (result.commitSha) {
        entry.upstreamCommitSha = result.commitSha;
        entry.pinnedRawManifestUrl = result.pinnedRawManifestUrl;
        pinnedCount++;
      }
      entry.contentSha256 = result.scan.sha256;
      entry.localScan = {
        status: result.scan.status,
        riskLevel: result.scan.riskLevel,
        findingsCount: result.scan.findings.length,
        ruleIds: result.scan.findings.map((f) => f.id),
        scannedAt: nowIso,
      };
      entry.versionCheckedAt = nowIso;

      // Quarantine critical local scan failures immediately — upstream SAFE never overrides!
      if (result.scan.status === 'fail') {
        quarantineMap[id] = {
          id,
          reason: 'static_scan_fail',
          riskLevel: result.scan.riskLevel,
          findings: result.scan.findings,
          commitSha: result.commitSha || null,
          contentSha256: result.scan.sha256,
          quarantinedAt: nowIso,
        };
        delete skillsMap[id];
        if (newIds.has(id)) newActiveCount = Math.max(0, newActiveCount - 1);
        newQuarantinedCount++;
      } else {
        entry.auditStatus = mergeAuditStatus(entry.auditStatus, result.scan.status);
      }
    });

    console.log(
      `[sync_from_skills_sh] Scanned ${checked} SKILL.md files (${foundVersions} versioned, ${pinnedCount} commit-SHA pinned, ${newQuarantinedCount} quarantined).`
    );
  }

  // Final pass: strip any blocklisted IDs and reconcile audit status with local scan
  for (const [id, entry] of Object.entries(skillsMap)) {
    if (isBlocklisted(id, blocklist)) {
      delete skillsMap[id];
      blockedCount++;
      continue;
    }
    if (!entry.versionCheckedAt) entry.version = null;
    const rec = auditMap.get(id);
    if (rec) {
      const { auditStatus, audits } = buildAuditFields(rec);
      entry.auditStatus = mergeAuditStatus(auditStatus, entry.localScan?.status || 'unverified');
      entry.audits = audits;
    } else if (!entry.auditStatus || !Array.isArray(entry.audits)) {
      const { auditStatus, audits } = buildAuditFields(null);
      entry.auditStatus = mergeAuditStatus(auditStatus, entry.localScan?.status || 'unverified');
      entry.audits = audits;
    } else if (entry.localScan?.status) {
      entry.auditStatus = mergeAuditStatus(entry.auditStatus, entry.localScan.status);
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

  const nextQuarantine = {
    schemaVersion: '1.0.0',
    updatedAt: nowIso,
    totalQuarantined: Object.keys(quarantineMap).length,
    skills: quarantineMap,
  };
  fs.writeFileSync(QUARANTINE_PATH, JSON.stringify(nextQuarantine, null, 2) + '\n', 'utf8');

  const catalogMinPath = path.join(ROOT, 'catalog.min.json');
  if (fs.existsSync(catalogMinPath)) {
    const minItems = JSON.parse(fs.readFileSync(catalogMinPath, 'utf8'));
    if (Array.isArray(minItems)) {
      const filtered = minItems.filter((item) => !isBlocklisted(item.id, blocklist) && !quarantineMap[item.id]);
      for (const item of filtered) {
        const meta = skillsMap[item.id];
        if (meta) {
          item.version = meta.version ?? null;
          item.auditStatus = meta.auditStatus;
          item.audits = meta.audits;
          if (meta.upstreamCommitSha) item.upstreamCommitSha = meta.upstreamCommitSha;
          if (meta.contentSha256) item.contentSha256 = meta.contentSha256;
        } else {
          item.version = null;
          const { auditStatus, audits } = buildAuditFields(null);
          item.auditStatus = auditStatus;
          item.audits = audits;
        }
      }
      fs.writeFileSync(catalogMinPath, JSON.stringify(filtered, null, 2) + '\n', 'utf8');
    }
  }

  const summary = {
    fetchedCount,
    newActiveCount,
    quarantinedCount: newQuarantinedCount,
    blockedCount,
    totalSkills: nextManifest.totalSkills,
    requiresReview: newActiveCount > NEW_ACTIVE_REVIEW_THRESHOLD || newQuarantinedCount > 0,
  };
  writeGithubOutputs(summary);
  console.log('[sync_from_skills_sh] Summary:', JSON.stringify(summary));
}

main().catch((err) => {
  console.error('[sync_from_skills_sh] Failed:', err);
  process.exit(1);
});
