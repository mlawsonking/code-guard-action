#!/usr/bin/env node
// code-guard-action — scan a PR's added lines with Code Guard, annotate findings inline, optionally fail the check.
// Two modes:
//   Action mode  (GITHUB_EVENT_PATH + GITHUB_TOKEN + GITHUB_REPOSITORY set): fetches the PR diff from the GitHub API.
//   Local  mode  (no GitHub env): reads a unified diff from argv[2] (a file) or stdin — used for testing.
// No build step, no dependencies. Node 20+ (global fetch).
import fs from 'node:fs';

const API = (process.env.CODE_GUARD_API || 'https://code-guard-api.vercel.app').replace(/\/+$/, '');
const FAIL_ON = (process.env.FAIL_ON || 'block').toLowerCase();      // block | review | never
const RANK = { pass: 1, review: 2, block: 3 };
const log = (m) => process.stdout.write(String(m) + '\n');

function annotate(level, file, line, msg) {
  const safe = String(msg).replace(/\r?\n/g, ' ').replace(/::/g, ':').slice(0, 400);
  log(`::${level} file=${file},line=${line}::${safe}`);
}
function langOf(file) {
  const e = (file.split('.').pop() || '').toLowerCase();
  return { py: 'python', js: 'javascript', jsx: 'javascript', mjs: 'javascript', cjs: 'javascript', ts: 'typescript', tsx: 'typescript' }[e] || '';
}

async function getDiff() {
  const ev = process.env.GITHUB_EVENT_PATH, tok = process.env.GITHUB_TOKEN, repo = process.env.GITHUB_REPOSITORY;
  if (ev && tok && repo) {
    let payload; try { payload = JSON.parse(fs.readFileSync(ev, 'utf8')); } catch { payload = {}; }
    const num = payload.pull_request && payload.pull_request.number;
    if (!num) { log('Not a pull_request event — nothing to scan.'); process.exit(0); }
    const r = await fetch(`https://api.github.com/repos/${repo}/pulls/${num}`, {
      headers: { Authorization: `Bearer ${tok}`, Accept: 'application/vnd.github.v3.diff', 'User-Agent': 'code-guard-action' },
    });
    if (!r.ok) { log(`Could not fetch PR diff (HTTP ${r.status}); skipping.`); process.exit(0); }
    return await r.text();
  }
  const arg = process.argv[2];
  if (arg && fs.existsSync(arg)) return fs.readFileSync(arg, 'utf8');
  try { return fs.readFileSync(0, 'utf8'); } catch { return ''; }
}

function splitByFile(diff) {
  const out = [];
  let cur = null;
  for (const ln of diff.split('\n')) {
    if (ln.startsWith('diff --git ')) { if (cur) out.push(cur); cur = [ln]; }
    else if (cur) cur.push(ln);
  }
  if (cur) out.push(cur);
  return out.map((body) => {
    let file = null;
    for (const l of body) { if (l.startsWith('+++ ')) { file = l.slice(4).replace(/^b\//, '').trim(); break; } }
    return { file, diff: body.join('\n') };
  }).filter((p) => p.file && p.file !== '/dev/null');
}

async function scan(file, chunk) {
  try {
    const r = await fetch(`${API}/api/scan-diff`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'code-guard-action' },
      body: JSON.stringify({ diff: chunk, language: langOf(file) || undefined }),
    });
    return r.ok ? await r.json() : null;
  } catch { return null; }
}

(async () => {
  const diff = await getDiff();
  if (!diff || !diff.trim()) { log('Empty diff — nothing to scan.'); return; }
  const files = splitByFile(diff);
  if (!files.length) { log('No added/modified source files to scan.'); return; }

  let worst = 'pass', total = 0;
  const summary = [];
  for (const f of files) {
    const res = await scan(f.file, f.diff);
    if (!res || !res.ok) { log(`(skipped ${f.file}: scan unavailable)`); continue; }
    const findings = res.findings || [];
    for (const fd of findings) {
      const level = (fd.severity === 'critical' || fd.severity === 'high') ? 'error' : 'warning';
      annotate(level, f.file, fd.line || 1, `[Code Guard] ${fd.message}${fd.remediation ? ' — ' + fd.remediation : ''}`);
      total++;
    }
    if (RANK[res.verdict] > RANK[worst]) worst = res.verdict;
    if (findings.length) summary.push(`  ${f.file}: ${res.verdict} (${findings.length} finding${findings.length === 1 ? '' : 's'})`);
  }

  log('');
  log(`Code Guard scanned ${files.length} file(s): ${total} finding(s), worst verdict "${worst}".`);
  summary.forEach(log);
  const gho = process.env.GITHUB_OUTPUT;
  if (gho) { try { fs.appendFileSync(gho, `verdict=${worst}\nfindings=${total}\n`); } catch {} }

  if (FAIL_ON !== 'never' && RANK[worst] >= (RANK[FAIL_ON] || 3)) {
    log(`\nFailing the check (fail-on=${FAIL_ON}, verdict=${worst}). Set fail-on: review|never to change this.`);
    process.exit(1);
  }
  log('Check passed.');
})();
