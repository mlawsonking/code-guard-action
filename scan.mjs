#!/usr/bin/env node
// code-guard-action — scan a pull request's added lines and annotate the findings inline.
//
// Two modes:
//   Action mode  (GITHUB_EVENT_PATH + GITHUB_TOKEN + GITHUB_REPOSITORY set): fetches the PR diff
//                from the GitHub API.
//   Local  mode  (no GitHub env): reads a unified diff from argv[2] or stdin. Used by the tests.
//
// The rules run in this process, from core/, which is a copy of the agent-guards detection engines.
// They used to be an HTTP call to code-guard-api.vercel.app. Two reasons that changed: a CI check
// that goes red because someone else's hosting had a bad afternoon is a check people learn to
// ignore, and the whole point of these engines is that they do not need a server. Setting the `api`
// input to something other than the default still switches back to the hosted scanner, so a
// self-hosted deployment keeps working.
//
// What is scanned:
//   code + secrets   the added lines of every changed file, with line numbers from the new file
//   packages         dependency names added to package.json, requirements.txt or pyproject.toml:
//                    a local name check, plus OSV for known vulnerabilities and malware advisories
//
// No build step and no dependencies. Node 20+.

import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { scanDiff } = require('./core/engines/code.js');
const { inspect } = require('./core/engines/pkgname.js');
const { vulns } = require('./core/engines/packages.js');

const DEFAULT_API = 'https://code-guard-api.vercel.app';
const API = (process.env.CODE_GUARD_API || DEFAULT_API).replace(/\/+$/, '');
const USE_API = API !== DEFAULT_API;
const FAIL_ON = (process.env.FAIL_ON || 'block').toLowerCase();      // block | review | never
const CHECK_PACKAGES = (process.env.CHECK_PACKAGES || 'true').toLowerCase() !== 'false';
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
    if (!num) { log('Not a pull_request event, nothing to scan.'); process.exit(0); }
    const r = await fetch(`https://api.github.com/repos/${repo}/pulls/${num}`, {
      headers: { Authorization: `Bearer ${tok}`, Accept: 'application/vnd.github.v3.diff', 'User-Agent': 'code-guard-action' },
    });
    if (!r.ok) { log(`Could not fetch the PR diff (HTTP ${r.status}), skipping.`); process.exit(0); }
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

function addedLines(chunk) {
  return chunk.split('\n').filter((l) => l.startsWith('+') && !l.startsWith('+++')).map((l) => l.slice(1));
}

async function scanHosted(file, chunk) {
  try {
    const r = await fetch(`${API}/api/scan-diff`, {
      method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'code-guard-action' },
      body: JSON.stringify({ diff: chunk, language: langOf(file) || undefined }),
    });
    return r.ok ? await r.json() : null;
  } catch { return null; }
}

// Dependency names added by this PR. Only added lines, so an unchanged dependency list produces
// nothing and a PR that adds one package reports on that package.
const MANIFESTS = /(^|\/)(package\.json|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile)$/i;

function addedDependencies(file, chunk) {
  const base = path.basename(file).toLowerCase();
  const found = [];
  // Walk the hunks so each dependency is reported on the line it occupies in the new file. Pointing
  // every one of them at line 1 makes the annotation useless in a review, which is the only place
  // anyone will read it.
  let lineNo = 0;
  for (const raw of chunk.split('\n')) {
    const hunk = raw.match(/^@@\s*-\d+(?:,\d+)?\s+\+(\d+)/);
    if (hunk) { lineNo = parseInt(hunk[1], 10); continue; }
    if (raw.startsWith('+++') || raw.startsWith('---')) continue;
    if (raw.startsWith('-')) continue;
    const line = raw.startsWith('+') ? raw.slice(1) : raw;
    const isAdded = raw.startsWith('+');
    const at = lineNo;
    lineNo++;
    if (!isAdded) continue;
    if (base === 'package.json') {
      // "name": "^1.2.3" inside a dependency block. The diff is not valid JSON on its own, so this
      // reads the line shape rather than parsing, and a version that is a URL or a path is skipped
      // because it is not a registry name.
      const m = line.match(/^\s*"(@?[\w.\-/]+)"\s*:\s*"([^"]*)"/);
      if (m && !/^(name|version|description|main|module|types|license|author|homepage|repository|bugs|type|private|scripts|engines)$/i.test(m[1])
          && !/^(https?:|git|file:|link:|workspace:|portal:|npm:)/i.test(m[2])) {
        found.push({ name: m[1], version: m[2], ecosystem: 'npm', line: at });
      }
    } else if (base.startsWith('requirements') || base === 'pipfile' || base === 'pyproject.toml') {
      const m = line.match(/^\s*"?([A-Za-z][A-Za-z0-9._-]{1,})"?\s*(?:[=<>!~]=?|\s*=\s*")\s*"?([0-9][\w.*]*)?/);
      if (m && !/^(name|version|description|requires-python|readme|license|authors|dependencies|build-backend|requires)$/i.test(m[1])) {
        found.push({ name: m[1], version: m[2], ecosystem: 'pypi', line: at });
      }
    }
  }
  return found;
}

const OSV_ECO = { npm: 'npm', pypi: 'PyPI' };

async function checkPackages(deps) {
  const results = [];
  for (const d of deps) {
    const local = inspect(d.name, d.ecosystem);
    let advisories = null;
    let advisoryError = null;
    try {
      const v = await vulns(OSV_ECO[d.ecosystem], d.name, d.version && /^[0-9]/.test(d.version) ? d.version : undefined);
      if (v.error) advisoryError = v.error; else advisories = v.list || [];
    } catch (e) { advisoryError = String((e && e.message) || e); }
    results.push({ ...d, local, advisories, advisoryError });
  }
  return results;
}

(async () => {
  const diff = await getDiff();
  if (!diff || !diff.trim()) { log('Empty diff, nothing to scan.'); return; }
  const files = splitByFile(diff);
  if (!files.length) { log('No added or modified source files to scan.'); return; }

  let worst = 'pass';
  let total = 0;
  const summary = [];
  const unscanned = [];
  const allDeps = [];

  for (const f of files) {
    let res;
    if (USE_API) {
      res = await scanHosted(f.file, f.diff);
      if (!res || !res.ok) { unscanned.push(`${f.file}: the hosted scanner at ${API} did not answer`); continue; }
    } else {
      try {
        res = scanDiff(f.diff, langOf(f.file) || undefined);
      } catch (e) {
        unscanned.push(`${f.file}: ${String((e && e.message) || e)}`);
        continue;
      }
    }

    for (const fd of res.findings || []) {
      const level = (fd.severity === 'critical' || fd.severity === 'high') ? 'error' : 'warning';
      annotate(level, f.file, fd.line || 1, `[Code Guard] ${fd.message}${fd.remediation ? ' - ' + fd.remediation : ''} [${fd.id}]`);
      total++;
    }
    if (RANK[res.verdict] > RANK[worst]) worst = res.verdict;
    if ((res.findings || []).length) summary.push(`  ${f.file}: ${res.verdict} (${res.findings.length} finding${res.findings.length === 1 ? '' : 's'})`);

    if (CHECK_PACKAGES && MANIFESTS.test(f.file)) {
      for (const d of addedDependencies(f.file, f.diff)) allDeps.push({ ...d, file: f.file });
    }
  }

  // Packages, if this PR added any.
  let packagesChecked = 0;
  if (allDeps.length) {
    const capped = allDeps.slice(0, 50);
    const results = await checkPackages(capped);
    packagesChecked = results.length;
    for (const r of results) {
      for (const finding of r.local.findings || []) {
        const level = finding.severity === 'critical' ? 'error' : 'warning';
        annotate(level, r.file, r.line || 1, `[Code Guard] dependency ${r.name}: ${finding.message} [${finding.id}]`);
        total++;
        if (finding.severity === 'critical') worst = 'block';
        else if (RANK.review > RANK[worst]) worst = 'review';
      }
      if (r.advisoryError) {
        // The lookup did not run. It does not get to read as "no advisories".
        unscanned.push(`${r.name}: the OSV lookup failed (${r.advisoryError}), so it was NOT checked for vulnerabilities or malware`);
      } else if (r.advisories && r.advisories.length) {
        const malicious = r.advisories.some((a) => a.malicious);
        annotate(malicious ? 'error' : 'warning', r.file, r.line || 1,
          `[Code Guard] dependency ${r.name}: ${malicious ? 'flagged as MALICIOUS in OSV' : `${r.advisories.length} known vulnerability(ies) in OSV`} (${r.advisories.slice(0, 3).map((a) => a.id).join(', ')})`);
        total++;
        if (malicious) worst = 'block';
        else if (RANK.review > RANK[worst]) worst = 'review';
      }
    }
    if (allDeps.length > capped.length) {
      unscanned.push(`${allDeps.length - capped.length} further added dependency(ies) were not checked: the per-run cap is 50`);
    }
  }

  // A file or a lookup that did not run must not leave the verdict at pass. The previous version
  // logged "(skipped …)" and carried on, so a scanner outage produced a green check with zero
  // findings, which is the most dangerous output this action can produce.
  if (unscanned.length && RANK.review > RANK[worst]) worst = 'review';

  log('');
  log(`Code Guard scanned ${files.length - unscanned.length} of ${files.length} changed file(s)${packagesChecked ? ` and ${packagesChecked} added dependency(ies)` : ''}: ${total} finding(s), worst verdict "${worst}".`);
  summary.forEach(log);
  if (unscanned.length) {
    log('');
    log(`${unscanned.length} check(s) did not run. Treat these as unknown, not as clean:`);
    unscanned.forEach((u) => log(`  ${u}`));
  }
  log('');
  log(USE_API
    ? `Rules ran on ${API}.`
    : `Rules ran in this job: no scanning service was contacted.${packagesChecked ? ' OSV was queried, for the added dependencies only.' : ''}`);

  const gho = process.env.GITHUB_OUTPUT;
  if (gho) {
    try {
      fs.appendFileSync(gho, `verdict=${worst}\nfindings=${total}\npackages-checked=${packagesChecked}\nunscanned=${unscanned.length}\n`);
    } catch { /* an unwritable output file is not a reason to fail the run */ }
  }

  if (FAIL_ON !== 'never' && RANK[worst] >= (RANK[FAIL_ON] || 3)) {
    log(`\nFailing the check (fail-on=${FAIL_ON}, verdict=${worst}). Set fail-on: review or never to change this.`);
    process.exit(1);
  }
  log('Check passed.');
})();
