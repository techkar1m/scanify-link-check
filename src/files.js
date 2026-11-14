'use strict';
// Walk the given paths and return the text files worth scanning.

const fs = require('fs');
const path = require('path');

const DEFAULT_IGNORE = ['.git', 'node_modules', 'vendor', 'dist', 'build', '.next', 'coverage', '.venv', 'venv', '__pycache__'];
const MAX_FILE_BYTES = 2 * 1024 * 1024;

function listFiles(roots, { extensions, ignore = [], cwd = process.cwd() }) {
  const exts = new Set(extensions.map(e => '.' + e.replace(/^\./, '').toLowerCase()));
  const skipDirs = new Set([...DEFAULT_IGNORE, ...ignore]);
  const found = new Set();

  function visit(p) {
    let st;
    try { st = fs.lstatSync(p); } catch { return; }
    if (st.isSymbolicLink()) return;
    if (st.isDirectory()) {
      if (skipDirs.has(path.basename(p))) return;
      for (const name of fs.readdirSync(p).sort()) visit(path.join(p, name));
    } else if (st.isFile() && st.size <= MAX_FILE_BYTES && exts.has(path.extname(p).toLowerCase())) {
      found.add(path.relative(cwd, p).split(path.sep).join('/'));
    }
  }

  for (const r of roots) visit(path.resolve(cwd, r));
  return [...found];
}

module.exports = { listFiles, DEFAULT_IGNORE };
