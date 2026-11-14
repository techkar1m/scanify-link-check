'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { run } = require('../src/index');
const { scanAll } = require('../src/scan');

function fakeFetch(verdicts, calls = []) {
  return async (url, init) => {
    const { urls } = JSON.parse(init.body);
    calls.push(urls);
    return {
      status: 200,
      headers: { get: () => null },
      json: async () => ({ success: true, locked: true, data: { urls, results: urls.map(u => ({ url: u, verdict: verdicts[u] ?? null })) } }),
    };
  };
}

function inRepo(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'slc-'));
  for (const [name, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
    fs.writeFileSync(path.join(dir, name), body);
  }
  const old = process.cwd();
  const env = { ...process.env };
  process.chdir(dir);
  for (const k of Object.keys(process.env)) if (k.startsWith('INPUT_') || k === 'GITHUB_OUTPUT' || k === 'GITHUB_STEP_SUMMARY') delete process.env[k];
  process.env.GITHUB_OUTPUT = path.join(dir, 'out.txt');
  process.env.GITHUB_STEP_SUMMARY = path.join(dir, 'summary.md');
  return fn(dir).finally(() => { process.chdir(old); process.env = env; });
}

test('fails on a malicious link, annotates its line and writes outputs', () => inRepo({
  'README.md': 'ok https://good.dev\n\nbad https://evil.click/login\n',
  'docs/a.md': 'again https://evil.click/login',
  'node_modules/x/README.md': 'https://ignored.dev',
}, async dir => {
  const lines = [];
  const { code, counts } = await run({ fetchImpl: fakeFetch({ 'https://evil.click/login': 'Malicious' }), stdout: s => lines.push(s), wait: async () => {} });
  assert.strictEqual(code, 1);
  assert.strictEqual(counts.malicious, 1);
  assert.strictEqual(counts.unrated, 1);
  assert.ok(lines.includes('::error file=README.md,line=3,title=Malicious link::https://evil.click/login was rated Malicious by Scanify. Check it at https://scanify.to before keeping it in the docs.'));
  assert.ok(lines.some(l => l.startsWith('::error file=docs/a.md,line=1,')));
  assert.ok(!lines.join('\n').includes('ignored.dev'));
  assert.match(fs.readFileSync(path.join(dir, 'out.txt'), 'utf8'), /malicious=1/);
  assert.match(fs.readFileSync(path.join(dir, 'summary.md'), 'utf8'), /evil\.click\/login/);
}));

test('suspicious only warns by default and fails with fail-on: suspicious', () => inRepo({
  'README.md': 'https://odd.top/x',
}, async () => {
  const fetchImpl = fakeFetch({ 'https://odd.top/x': 'Suspicious' });
  const lines = [];
  assert.strictEqual((await run({ fetchImpl, stdout: s => lines.push(s) })).code, 0);
  assert.ok(lines.some(l => l.startsWith('::warning file=README.md,line=1,')));
  process.env['INPUT_FAIL-ON'] = 'suspicious';
  assert.strictEqual((await run({ fetchImpl, stdout: () => {} })).code, 1);
}));

test('an outage warns but does not fail unless fail-on-error is set', () => inRepo({
  'README.md': 'https://good.dev',
}, async () => {
  const down = async () => { throw new Error('connect ECONNREFUSED'); };
  const lines = [];
  const r = await run({ fetchImpl: down, stdout: s => lines.push(s), wait: async () => {} });
  assert.strictEqual(r.code, 0);
  assert.ok(lines.some(l => l.startsWith('::warning title=Scanify Link Check::')));
  process.env['INPUT_FAIL-ON-ERROR'] = 'true';
  assert.strictEqual((await run({ fetchImpl: down, stdout: () => {}, wait: async () => {} })).code, 1);
}));

test('sends batches of 20 and waits between them', async () => {
  const urls = Array.from({ length: 45 }, (_, i) => `https://s${i}.dev/`);
  const calls = [];
  const waits = [];
  const res = await scanAll(urls, { fetchImpl: fakeFetch({}, calls), wait: async ms => waits.push(ms) });
  assert.deepStrictEqual(calls.map(c => c.length), [20, 20, 5]);
  assert.strictEqual(waits.length, 2);
  assert.strictEqual(res.size, 45);
  assert.strictEqual(res.get('https://s0.dev/').verdict, 'No verdict');
});

test('retries after a 429 then succeeds', async () => {
  let n = 0;
  const ok = fakeFetch({ 'https://a.dev/': 'Safe' });
  const fetchImpl = async (u, init) => (++n === 1 ? { status: 429, headers: { get: () => '30' }, json: async () => ({ success: false }) } : ok(u, init));
  const waits = [];
  const res = await scanAll(['https://a.dev/'], { fetchImpl, wait: async ms => waits.push(ms) });
  assert.deepStrictEqual(waits, [61_000]);
  assert.strictEqual(res.get('https://a.dev/').verdict, 'Safe');
});
