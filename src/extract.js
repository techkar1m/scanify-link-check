'use strict';
// Find http(s) links in text files, with the line each one is on.

const URL_RE = /\bhttps?:\/\/[^\s<>"'`\]{}|\\^]+/gi;

// Hosts that never need a check: reserved names, local addresses and
// placeholders that show up in docs as examples.
const RESERVED_HOSTS = ['localhost', 'example.com', 'example.org', 'example.net', 'scanify.to'];
const RESERVED_SUFFIXES = ['.example', '.test', '.invalid', '.localhost', '.local', '.internal', '.example.com', '.example.org', '.example.net'];

function trimTrailing(u) {
  let s = u.replace(/[.,;:!?*_~]+$/, '');
  // Drop a closing paren only when it is unbalanced, so the ")" of a
  // markdown link goes but https://en.wikipedia.org/wiki/Foo_(bar) stays.
  while (s.endsWith(')') && (s.match(/\(/g) || []).length < (s.match(/\)/g) || []).length) {
    s = s.slice(0, -1).replace(/[.,;:!?*_~]+$/, '');
  }
  return s;
}

function isPrivateHost(host) {
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    const [a, b] = host.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  return host.startsWith('[') || host.includes(':');
}

function hostMatches(host, list) {
  return list.some(h => host === h || host.endsWith('.' + h));
}

// Returns a normalised URL string, or null when the link should be skipped.
function normalise(raw, skipHosts = []) {
  const trimmed = trimTrailing(raw);
  let u;
  try { u = new URL(trimmed); } catch { return null; }
  const host = u.hostname.toLowerCase();
  if (!host || !host.includes('.') && host !== 'localhost') return null;
  if (host.includes('${') || host.includes('{{') || host.includes('%7b')) return null; // template placeholders
  if (RESERVED_HOSTS.includes(host) || RESERVED_SUFFIXES.some(s => host.endsWith(s))) return null;
  if (isPrivateHost(host)) return null;
  if (hostMatches(host, skipHosts)) return null;
  u.hash = '';
  return u.toString();
}

// text -> [{ url, line }] in order of appearance, one entry per occurrence.
function extractLinks(text, skipHosts = []) {
  const out = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    for (const m of lines[i].matchAll(URL_RE)) {
      const url = normalise(m[0], skipHosts);
      if (url) out.push({ url, line: i + 1 });
    }
  }
  return out;
}

module.exports = { extractLinks, normalise, trimTrailing };
