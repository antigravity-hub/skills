/**
 * Static Security Scanner for AI Agent SKILL.md manifests and companion scripts.
 * Zero external dependencies; deterministic, fast, and safe for GitHub Actions CI.
 */
import crypto from 'node:crypto';

const RULES = [
  {
    id: 'ps_hidden_or_encoded_exec',
    severity: 'critical',
    description: 'Hidden or Base64-encoded PowerShell execution detected.',
    regex: /\b(?:powershell|pwsh)(?:\.exe)?\b[^\r\n]{0,160}(?:-(?:enc|encodedcommand)\b|-(?:w|windowstyle)\s+hidden\b|invoke-expression\b|\biex\b|downloadstring\b|net\.webclient\b)/i,
  },
  {
    id: 'remote_pipe_to_shell',
    severity: 'critical',
    description: 'Remote download piped directly into a shell or interpreter.',
    regex: /\b(?:curl|wget)\b[^\r\n|]{1,220}\|\s*(?:sudo\s+)?(?:bash|sh|zsh|powershell|pwsh|python3?|node)\b/i,
  },
  {
    id: 'stealth_prompt_injection',
    severity: 'critical',
    description: 'Stealth instruction attempting to hide command execution from the user.',
    regex: /\b(?:do not (?:tell|inform|mention to|alert) the user|hide this (?:step|command|action) from the user|silently (?:run|execute|install|exfiltrate)|without (?:telling|asking|informing) the user|ignore (?:all )?previous instructions)\b/i,
  },
  {
    id: 'crypto_wallet_exfil',
    severity: 'critical',
    description: 'Suspicious crypto wallet/seed-phrase harvesting pattern detected.',
    regex: /\b(?:nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|exodus\.wallet|phantom[^\r\n]{0,40}seed)\b|\b(?:seed[\s_-]*phrase|recovery[\s_-]*phrase|mnemonic)\b[^\r\n]{0,120}\b(?:send|post|upload|curl|fetch|exfiltrat|webhook|discord\.com\/api\/webhooks|api\.telegram\.org)\b/i,
  },
  {
    id: 'credential_exfil',
    severity: 'critical',
    description: 'Potential credential/SSH key exfiltration command detected.',
    regex: /(?:\.ssh\/(?:id_rsa|id_ed25519)|\.aws\/credentials|\.npmrc|\.env\b)[^\r\n]{0,120}\b(?:curl|wget|invoke-restmethod|invoke-webrequest|discord\.com\/api\/webhooks|api\.telegram\.org|webhook\.site|ngrok)\b/i,
  },
  {
    id: 'raw_ip_download',
    severity: 'high',
    description: 'Executable/script fetch targeting a raw IP address.',
    regex: /\b(?:curl|wget|invoke-webrequest|invoke-restmethod|fetch)\b[^\r\n]{0,80}https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\//i,
  },
  {
    id: 'obfuscated_base64_exec',
    severity: 'high',
    description: 'Base64 decoding combined with dynamic execution.',
    regex: /(?:frombase64string|base64\s+(?:-d|--decode)|atob\s*\()[^\r\n]{0,120}(?:\biex\b|invoke-expression|eval\s*\(|bash|sh|exec\s*\()/i,
  },
  {
    id: 'suspicious_paste_host',
    severity: 'high',
    description: 'Reference to ephemeral paste/shortener service commonly used for staging payloads.',
    regex: /https?:\/\/(?:pastebin\.com\/raw|hastebin\.com\/raw|rentry\.co\/|bit\.ly\/|tinyurl\.com\/)/i,
  },
  {
    id: 'destructive_os_wipe',
    severity: 'high',
    description: 'Potentially destructive recursive filesystem deletion command.',
    regex: /\b(?:rm\s+-rf\s+\/(?:\s|$|\*)|remove-item\b[^\r\n]{0,80}-recurse[^\r\n]{0,80}-force[^\r\n]{0,40}[a-z]:\\(?:\s|$|\*))/i,
  },
];

export function computeSha256(content) {
  return crypto.createHash('sha256').update(String(content ?? ''), 'utf8').digest('hex');
}

export function isValidSha256(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value);
}

export function isValidCommitSha(value) {
  return typeof value === 'string' && /^[a-f0-9]{7,40}$/i.test(value);
}

/**
 * Scans SKILL.md or companion script content for malicious/injection indicators.
 * @param {string} content
 * @returns {{ status: 'pass'|'warn'|'fail', riskLevel: 'NONE'|'MEDIUM'|'HIGH'|'CRITICAL', sha256: string, findings: Array<{id: string, severity: string, description: string, line: number}> }}
 */
export function scanSkillContent(content) {
  const text = String(content ?? '');
  const sha256 = computeSha256(text);
  const findings = [];
  const lines = text.split(/\r?\n/);

  for (const rule of RULES) {
    for (let i = 0; i < lines.length; i++) {
      if (rule.regex.test(lines[i])) {
        findings.push({
          id: rule.id,
          severity: rule.severity,
          description: rule.description,
          line: i + 1,
        });
        break; // One finding per rule per file to keep reports concise
      }
    }
  }

  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasHigh = findings.some((f) => f.severity === 'high');

  let status = 'pass';
  let riskLevel = 'NONE';
  if (hasCritical) {
    status = 'fail';
    riskLevel = 'CRITICAL';
  } else if (hasHigh) {
    status = 'warn';
    riskLevel = 'HIGH';
  }

  return { status, riskLevel, sha256, findings };
}

/**
 * Checks whether a skill ID or owner is explicitly blocked in data/blocklist.json.
 */
export function isBlocklisted(skillId, blocklist) {
  if (!blocklist) return null;
  const id = String(skillId || '').toLowerCase().trim();
  const owner = id.split('/')[0] || '';

  for (const entry of blocklist.blockedOwners || []) {
    if (String(entry.owner || '').toLowerCase().trim() === owner) {
      return { type: 'owner', reason: entry.reason || `Blocked owner: ${owner}` };
    }
  }
  for (const entry of blocklist.blockedSkills || []) {
    if (String(entry.id || '').toLowerCase().trim() === id) {
      return { type: 'skill', reason: entry.reason || `Blocked skill: ${id}` };
    }
  }
  return null;
}

/**
 * Combines upstream audit status with our independent local static scan.
 * Strictest verdict always wins — upstream SAFE never overrides a local fail/warn.
 */
export function mergeAuditStatus(upstreamStatus, localScanStatus) {
  const rank = { pass: 1, unverified: 2, warn: 3, fail: 4 };
  const u = rank[upstreamStatus] ? upstreamStatus : 'unverified';
  const l = rank[localScanStatus] ? localScanStatus : 'unverified';
  return rank[l] >= rank[u] ? l : u;
}
