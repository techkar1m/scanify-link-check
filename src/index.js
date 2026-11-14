'use strict';
// Entry point for the Scanify Link Check action.

const fs = require('fs');
const { listFiles } = require('./files');
const { extractLinks } = require('./extract');
const { scanAll } = require('./scan');
const { summaryMarkdown, annotation } = require('./report');

const VERSION = '1.0.0';

function input(name, fallback = '') {
  const v = process.env[`INPUT_${name.replace(/ /g, '_').toUpperCase()}`];
  return v === undefined || v.trim() === '' ? fallback : v.trim();
}
const list = s => s.split(/[\s,]+/).map(x => x.trim()).filter(Boolean);

function setOutput(name, value) {
  if (process.env.GITHUB_OUTPUT) fs.appendFileSync(process.env.GITHUB_OUTPUT, `${name}=${value}\n`);
}

async function run({ env = process.env, fetchImpl = globalThis.fetch, wait, stdout = s => process.stdout.write(s + '\n') } = {}) {
  const paths = list(input('paths', '.'));
  const extensions = list(input('extensions', 'md,mdx,markdown,txt,rst,adoc,html,htm'));
  const ignore = list(input('ignore', ''));
  const skipHosts = list(input('skip-hosts', '')).map(h => h.toLowerCase());
  const failOn = input('fail-on', 'malicious').toLowerCase();
  const failOnError = input('fail-on-error', 'false').toLowerCase() === 'true';
  const maxLinks = Math.max(1, parseInt(input('max-links', '500'), 10) || 500);
  const baseUrl = input('scanify-url', 'https://scanify.to');
  if (!['malicious', 'suspicious', 'never'].includes(failOn)) throw new Error(`fail-on must be malicious, suspicious or never (got "${failOn}")`);

  const files = listFiles(paths, { extensions, ignore });
  const where = new Map(); // url -> [{ file, line }]
  for (const file of files) {
    let text;
    try { text = fs.readFileSync(file, 'utf8'); } catch { continue; }
    for (const { url, line } of extractLinks(text, skipHosts)) {
      if (!where.has(url)) where.set(url, []);
      where.get(url).push({ file, line });
    }
  }
  let urls = [...where.keys()];
  const skipped = Math.max(0, urls.length - maxLinks);
  urls = urls.slice(0, maxLinks);
  stdout(`Scanify Link Check ${VERSION}: ${urls.length} unique link(s) in ${files.length} file(s)${skipped ? `, ${skipped} over the max-links limit not checked` : ''}`);

  let results = new Map();
  let failure = null;
  if (urls.length) {
    try {
      results = await scanAll(urls, { baseUrl, fetchImpl, wait, userAgent: `scanify-link-check/${VERSION} (+https://github.com/techkar1m/scanify-link-check)`, log: stdout });
    } catch (e) {
      failure = e.message;
    }
  }

  const rows = urls.map(url => ({ url, where: where.get(url), ...(results.get(url) || { verdict: 'Could not check' }) }));
  const count = v => rows.filter(r => r.verdict === v).length;
  const counts = { checked: rows.length - (failure ? rows.length : 0), malicious: count('Malicious'), suspicious: count('Suspicious'), safe: count('Safe'), unrated: count('No verdict'), errors: failure ? rows.length : count('Could not check'), skipped };

  for (const r of rows) {
    if (r.verdict === 'Malicious' || r.verdict === 'Suspicious') for (const w of r.where) stdout(annotation(r, w, failOn));
  }
  if (failure) stdout(`::warning title=Scanify Link Check::${failure}. Links were not checked.`);

  if (env.GITHUB_STEP_SUMMARY) fs.appendFileSync(env.GITHUB_STEP_SUMMARY, summaryMarkdown(rows, counts, { failOn, failure, files: files.length }));
  for (const [k, v] of Object.entries(counts)) setOutput(k, v);

  const flagged = counts.malicious + (failOn === 'suspicious' ? counts.suspicious : 0);
  stdout(`Malicious: ${counts.malicious}  Suspicious: ${counts.suspicious}  Safe: ${counts.safe}  No verdict: ${counts.unrated}  Could not check: ${counts.errors}`);
  if (failOn !== 'never' && flagged > 0) return { code: 1, counts };
  if (failure && failOnError) return { code: 1, counts };
  return { code: 0, counts };
}

if (require.main === module) {
  run().then(({ code }) => { process.exitCode = code; }).catch(e => {
    process.stdout.write(`::error title=Scanify Link Check::${e.message}\n`);
    process.exitCode = 1;
  });
}

module.exports = { run };
