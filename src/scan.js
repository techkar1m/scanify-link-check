'use strict';
// Ask scanify.to for a basic verdict on each link, 20 links per request.
//
// Uses the free, keyless /api/tools/bulk endpoint. That endpoint allows 20
// requests a minute from one address, so batches are spaced out and a 429
// waits for the window to reset.

const BATCH = 20;

const sleep = ms => new Promise(r => setTimeout(r, ms));

function toVerdict(v) {
  if (v === 'Malicious' || v === 'Suspicious' || v === 'Safe') return v;
  return 'No verdict';
}

async function postBatch(urls, { baseUrl, fetchImpl, timeoutMs, userAgent }) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetchImpl(baseUrl.replace(/\/$/, '') + '/api/tools/bulk', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': userAgent },
      body: JSON.stringify({ urls }),
      signal: ctrl.signal,
    });
    let json = null;
    try { json = await res.json(); } catch { /* not JSON */ }
    return { status: res.status, json, retryAfter: Number(res.headers?.get?.('retry-after')) || 0 };
  } finally {
    clearTimeout(timer);
  }
}

// urls: unique list. Returns Map(url -> { verdict, error? }).
async function scanAll(urls, opts) {
  const {
    baseUrl = 'https://scanify.to',
    fetchImpl = globalThis.fetch,
    timeoutMs = 60_000,
    spacingMs = 3_200,
    maxRetries = 3,
    userAgent = 'scanify-link-check',
    wait = sleep,
    log = () => {},
  } = opts || {};
  const results = new Map();

  for (let i = 0; i < urls.length; i += BATCH) {
    const batch = urls.slice(i, i + BATCH);
    if (i > 0) await wait(spacingMs);
    let attempt = 0;
    for (;;) {
      let r;
      try {
        r = await postBatch(batch, { baseUrl, fetchImpl, timeoutMs, userAgent });
      } catch (e) {
        r = { status: 0, error: e.name === 'AbortError' ? 'timed out' : e.message };
      }
      if (r.status === 200 && r.json?.success) {
        const rows = r.json.data?.results || [];
        batch.forEach((url, k) => {
          const row = rows[k] || {};
          results.set(url, row.error ? { verdict: 'Could not check', error: row.error } : { verdict: toVerdict(row.verdict) });
        });
        break;
      }
      const retryable = r.status === 429 || r.status === 0 || r.status >= 500;
      if (retryable && attempt < maxRetries) {
        attempt++;
        const ms = r.status === 429 ? Math.max(r.retryAfter * 1000, 61_000) : 5_000 * attempt;
        log(`Scanify returned ${r.status || r.error}; retrying in ${Math.round(ms / 1000)}s`);
        await wait(ms);
        continue;
      }
      const why = r.json?.error || r.error || `HTTP ${r.status}`;
      const err = new Error(`Scanify could not check links: ${why}`);
      err.status = r.status;
      throw err;
    }
  }
  return results;
}

module.exports = { scanAll, toVerdict, BATCH };
