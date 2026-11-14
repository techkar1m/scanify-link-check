'use strict';
const test = require('node:test');
const assert = require('node:assert');
const { extractLinks, normalise } = require('../src/extract');

test('finds markdown, angle-bracket, html and bare links with line numbers', () => {
  const text = [
    '# Title',
    'See [docs](https://docs.acme.io/start) and <https://acme.io/a>.',
    '<a href="https://acme.io/b?x=1">b</a>',
    'Plain https://acme.io/c, then more.',
  ].join('\n');
  assert.deepStrictEqual(extractLinks(text), [
    { url: 'https://docs.acme.io/start', line: 2 },
    { url: 'https://acme.io/a', line: 2 },
    { url: 'https://acme.io/b?x=1', line: 3 },
    { url: 'https://acme.io/c', line: 4 },
  ]);
});

test('keeps balanced parentheses and drops the markdown closing paren', () => {
  assert.deepStrictEqual(extractLinks('[w](https://en.wikipedia.org/wiki/Foo_(bar))').map(l => l.url), ['https://en.wikipedia.org/wiki/Foo_(bar)']);
});

test('skips local, reserved, placeholder and user-listed hosts', () => {
  for (const u of ['http://localhost:3000', 'http://127.0.0.1/x', 'http://192.168.1.4', 'https://example.com/x',
    'https://api.example.com', 'https://my.test', 'https://${HOST}/x', 'https://{{host}}/x', 'https://scanify.to/x', 'http://intranet']) {
    assert.strictEqual(normalise(u), null, u);
  }
  assert.strictEqual(normalise('https://img.shields.io/badge/x', ['shields.io']), null);
  assert.strictEqual(normalise('https://shields.io', ['shields.io']), null);
  assert.strictEqual(normalise('https://notshields.io', ['shields.io']), 'https://notshields.io/');
});

test('drops the fragment so the same page is checked once', () => {
  assert.strictEqual(normalise('https://acme.io/p#section'), 'https://acme.io/p');
});
