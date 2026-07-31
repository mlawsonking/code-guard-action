#!/usr/bin/env node
// Runs the scanner against the fixtures and checks what it actually produced.
//
// The one that matters most is the last section. Before the rules moved into this repo, a file the
// scanner could not read was logged as "(skipped …)" and the run carried on, so a scanner outage
// produced a green check with zero findings. A CI check that goes green when it did not run is
// worse than no check, so there is a test that a file which cannot be scanned changes the verdict
// and gets named in the output.

import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCAN = path.join(HERE, '..', 'scan.mjs');

let pass = 0;
let fail = 0;
const failures = [];
function ck(name, cond, detail) {
  if (cond) { pass++; console.log(`  ok   ${name}`); }
  else { fail++; failures.push(name); console.log(`  FAIL ${name}${detail ? `  (${String(detail).slice(0, 300)})` : ''}`); }
}

function run(fixture, env = {}) {
  const r = spawnSync(process.execPath, [SCAN, path.join(HERE, fixture)], {
    encoding: 'utf8',
    env: { ...process.env, FAIL_ON: 'never', ...env },
  });
  return { status: r.status, out: (r.stdout || '') + (r.stderr || '') };
}

console.log('\ncode rules on a plain diff');
{
  const r = run('sample.diff');
  ck('flags os.system', /py-os-system/.test(r.out));
  ck('flags eval', /js-eval/.test(r.out));
  ck('annotates with a file and a line', /::error file=app\.py,line=3::/.test(r.out), r.out);
  ck('leaves the harmless file alone', !/notes\.txt/.test(r.out.split('\n').filter((l) => l.startsWith('::')).join('\n')));
  ck('reports the worst verdict', /worst verdict "block"/.test(r.out), r.out);
  ck('says the rules ran here rather than on a server', /no scanning service was contacted/.test(r.out));
}

console.log('\nsecrets and dependencies');
{
  const r = run('deps.diff');
  ck('flags a hardcoded credential', /hardcoded-aws-access-key/.test(r.out));
  ck('flags a typosquatted npm dependency', /crossenv.*pkg-name-separator/s.test(r.out));
  ck('flags a typosquatted PyPI dependency', /reqeusts/.test(r.out));
  ck('points a dependency finding at the line that added it', /file=package\.json,line=6::/.test(r.out), r.out);
  ck('does not flag an ordinary dependency by name', !/dependency express:/.test(r.out));
  ck('counts the dependencies it checked', /added dependency\(ies\)/.test(r.out));
}

console.log('\nOSV, when it can be reached');
{
  const r = run('deps.diff');
  const reachedOsv = /known vulnerability\(ies\) in OSV/.test(r.out);
  const admittedFailure = /the OSV lookup failed/.test(r.out);
  ck('either OSV answered or the failure is stated, never neither', reachedOsv || admittedFailure, r.out.slice(-600));
  if (!reachedOsv) console.log('       (OSV was unreachable in this run; the failure path was exercised instead)');
}

console.log('\nchecks that could not run');
{
  // Point the scanner at a hosted API that does not exist. Every file then fails to scan, which is
  // exactly the outage this test exists for.
  const r = run('sample.diff', { CODE_GUARD_API: 'https://127.0.0.1:9/does-not-exist' });
  ck('a total scanner outage does not produce a pass', !/worst verdict "pass"/.test(r.out), r.out);
  ck('the files that were not scanned are named', /did not run/.test(r.out) && /app\.py/.test(r.out), r.out);
  ck('and it says not to read them as clean', /Treat these as unknown, not as clean/.test(r.out));
  ck('the scanned count is honest about how many actually were', /scanned 0 of 3/.test(r.out), r.out);
}

console.log('\nexit codes');
{
  const block = spawnSync(process.execPath, [SCAN, path.join(HERE, 'sample.diff')], { encoding: 'utf8', env: { ...process.env, FAIL_ON: 'block' } });
  ck('fail-on block exits 1 on a block verdict', block.status === 1);
  const never = spawnSync(process.execPath, [SCAN, path.join(HERE, 'sample.diff')], { encoding: 'utf8', env: { ...process.env, FAIL_ON: 'never' } });
  ck('fail-on never exits 0 on the same diff', never.status === 0);
}

console.log('\noutputs');
{
  const out = path.join(HERE, '.github-output-test');
  try { fs.unlinkSync(out); } catch { /* first run */ }
  spawnSync(process.execPath, [SCAN, path.join(HERE, 'sample.diff')], { encoding: 'utf8', env: { ...process.env, FAIL_ON: 'never', GITHUB_OUTPUT: out } });
  const written = fs.readFileSync(out, 'utf8');
  ck('writes the verdict output', /^verdict=block$/m.test(written), written);
  ck('writes the findings output', /^findings=\d+$/m.test(written), written);
  ck('the original output names are unchanged', /verdict=/.test(written) && /findings=/.test(written));
  fs.unlinkSync(out);
}

console.log(`\ncode-guard-action: ${pass} passed, ${fail} failed`);
if (fail) { console.log('failed: ' + failures.join(', ')); process.exit(1); }
