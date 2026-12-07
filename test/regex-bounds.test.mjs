import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { DETECTORS, scan, redact, compilePolicy } from '../dist/index.js';
import { regexBounds, profileText, mayMatch, BoundsIndex } from '../dist/regex-bounds.js';

// scanString skips a detector when the string is shorter than the pattern's
// shortest match, or lacks a character or a pair of characters every match
// needs. That is only safe if the bounds never exclude a real match, so these
// tests check every match a pattern finds against its own bounds.

function checkMatches(re, text) {
  const bounds = regexBounds(re);
  const flags = re.flags.includes('g') ? re.flags : re.flags + 'g';
  const global = new RegExp(re.source, flags);
  for (const m of text.matchAll(global)) {
    // The gate looks at the whole string; the match itself is a stricter test.
    if (m[0].length) {
      assert.ok(mayMatch(bounds, profileText(m[0])), `${re} matched ${JSON.stringify(m[0])}, outside its bounds`);
    } else {
      assert.equal(bounds.minLength, 0, `${re} matched the empty string`);
    }
    assert.ok(mayMatch(bounds, profileText(text)), `${re} would be skipped on ${JSON.stringify(text)}`);
  }
}

test('hand-picked patterns get the bounds they should', () => {
  const cases = [
    [/a?/, 0],
    [/abc/, 3],
    [/(?:ab|c)d/, 2],
    [/a{3,}/, 3],
    [/a{2,5}b*/, 2],
    [/(?<=@)b(?=c)/, 1],
    [/\bx\B/, 1],
    [/(a)\1/, 1],
    [/(?<n>ab)\k<n>/, 2],
    [/x{/, 2],
    [/[a-z]+@[a-z]+\.[a-z]{2,}/, 6],
    [/😀?/u, 0],
    [/😀{2}/u, 2],
    [/\u{1F600}/u, 1],
    [/^$/, 0],
    [/./s, 1],
    [/[]/, 1],
  ];
  for (const [re, min] of cases) assert.equal(regexBounds(re).minLength, min, String(re));
  // Patterns the parser does not model are never skipped.
  for (const [source, flags] of [['a', 'v'], ['(?i:a)b', '']]) {
    let re;
    try {
      re = new RegExp(source, flags);
    } catch {
      continue; // this Node does not have the syntax yet
    }
    assert.deepEqual(regexBounds(re), { minLength: 0, required: [], pairs: [] }, String(re));
  }
});

test('case folding, non-ASCII text and backreferences never get a pattern skipped wrongly', () => {
  // The Kelvin sign folds to k and the long s to s under the u and i flags.
  for (const [re, text] of [
    [/k/iu, 'K'],
    [/s/iu, 'ſ'],
    [/\w/iu, 'ſ'],
    [/[a-z]/iu, 'K'],
    [/KEY/iu, 'KEY'],
    [/[^a-z]/iu, 'S'],
    [/\W/iu, 's'],
    [/é/i, 'É'],
    [/[à-ÿ]/i, 'À'],
    // Negated sets and the upper-case shorthands also match non-ASCII text.
    [/[^\w]/, 'é'],
    [/[^a-z0-9]/, '😀'],
    [/\W/, '\u00A0'],
    [/\D/, 'ü'],
    [/\s/, '\u00A0'],
    [/\s/, '\u2028'],
    [/[^\d]x/, 'éx'],
    // A backreference sits between its neighbours: `a` is not next to `c` here.
    [/(b)(a)\1c/, 'babc'],
    [/(b)a\k<n>?(?<n>c)/, 'bac'],
  ]) {
    checkMatches(re, text);
  }
});

test('every built-in detector: each match fits the bounds', () => {
  const texts = [];
  const cases = JSON.parse(readFileSync(new URL('../spec/conformance/cases.json', import.meta.url), 'utf8')).cases;
  for (const c of cases) if (typeof c.input === 'string') texts.push(c.input);
  // String literals from the whole test suite: the samples every detector is tested with.
  const dir = new URL('./', import.meta.url);
  for (const f of readdirSync(dir)) {
    if (!f.endsWith('.mjs')) continue;
    const src = readFileSync(new URL(f, dir), 'utf8');
    for (const m of src.matchAll(/'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\$]|\\.)*)`/g)) {
      const s = m[1] ?? m[2] ?? m[3];
      if (s && s.length > 3) texts.push(s);
    }
  }
  let matched = 0;
  for (const det of DETECTORS) {
    for (const text of texts) {
      det.pattern.lastIndex = 0;
      if (!det.pattern.test(text)) continue;
      matched++;
      checkMatches(det.pattern, text);
    }
  }
  assert.ok(matched > 1000, `only ${matched} matches checked`);
});

test('the index marks every detector that matches', () => {
  const texts = JSON.parse(readFileSync(new URL('../spec/conformance/cases.json', import.meta.url), 'utf8'))
    .cases.map((c) => c.input)
    .filter((t) => typeof t === 'string');
  const index = new BoundsIndex(DETECTORS.map((d) => regexBounds(d.pattern)));
  let marked = 0;
  for (const text of texts) {
    const scan = index.begin(text, true);
    try {
      if (!scan.marks) continue; // long text: every detector is tested
      DETECTORS.forEach((det, i) => {
        const re = new RegExp(det.pattern.source, det.pattern.flags.replace(/[gy]/g, ''));
        if (re.test(text)) {
          assert.equal(scan.marks[i], 1, `${det.id} matches ${JSON.stringify(text.slice(0, 80))} but was not marked`);
          marked++;
        }
      });
    } finally {
      index.end(scan);
    }
  }
  assert.ok(marked > 100, `only ${marked} matches checked`);
});

test('random patterns on random text: no match is ever outside the bounds', () => {
  let seed = 20261208;
  const rand = (n) => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed % n;
  };
  const pick = (list) => list[rand(list.length)];
  const atoms = [
    'a', 'b', 'k', 'K', 's', 'S', 'é', '\\u212A', '\\u017F', '😀', '-', ':', '=', '\\.', '_', '1',
    '.', '\\d', '\\w', '\\W', '\\s', '\\S', '[a-c]', '[^b]', '[k-m]', '[A-Z_]', '[:=]', '[\\d-]', '[é-ü]', '[^\\w]',
    '\\x41', '\\t', '\\b', '\\B', '^', '$', '\\1', 'ab', 'k_', 'gh',
  ];
  const quantifiers = ['', '', '', '?', '*', '+', '{2}', '{0,2}', '{1,3}', '+?'];
  const gen = (depth) => {
    const parts = [];
    const n = 1 + rand(4);
    for (let i = 0; i < n; i++) {
      const r = rand(10);
      let atom;
      if (depth < 2 && r === 0) atom = `(?:${gen(depth + 1)}|${gen(depth + 1)})`;
      else if (depth < 2 && r === 1) atom = `(${gen(depth + 1)})`;
      else if (depth < 2 && r === 2) atom = `(?${pick(['=', '!', '<=', '<!'])}${gen(depth + 1)})`;
      else atom = pick(atoms);
      const q = /^[\^$]|^\\[bB]$|^\(\?[=!<]/.test(atom) ? '' : pick(quantifiers);
      parts.push(atom + q);
    }
    return parts.join('');
  };
  const alphabet = ['a', 'b', 'c', 'k', 'K', 's', 'S', 'K', 'ſ', 'é', 'É', '😀', '-', ':', '=', '.', '_', '1', ' ', '\t', 'x', 'Z'];
  let checked = 0;
  for (let i = 0; i < 8000; i++) {
    const source = gen(0);
    const flags = pick(['', 'i', 'u', 'iu', 'm', 's']);
    let re;
    try {
      re = new RegExp(source, flags);
    } catch {
      continue;
    }
    for (let j = 0; j < 8; j++) {
      let text = '';
      const len = rand(12);
      for (let k = 0; k < len; k++) text += pick(alphabet);
      checkMatches(re, text);
      checked++;
    }
  }
  assert.ok(checked > 40000);
});

test('a short or plain string gives the same result as before the gate', () => {
  // Values a log line repeats: none of them is a secret, and none is skipped wrongly.
  for (const text of ['POST', 'pro', 'api.example.com', 'curl/8.7.1', 'ECONNREFUSED', 'A-100']) {
    assert.deepEqual(scan(text), []);
    assert.equal(redact(text), text);
  }
  assert.equal(redact('4111 1111 1111 1111'), '**** **** **** 1111');
});

test('a scan started from inside another scan does not disturb it', () => {
  // A custom detector's validate runs mid-scan. Here it redacts other text
  // with the same policy, so the inner scan runs while the outer one is still
  // using its reusable profile.
  const inner = 'token ghp_' + 'b'.repeat(36) + ' and bob@example.com';
  let policy;
  const ticket = {
    id: 'ticket',
    label: 'Ticket',
    why: 'internal id',
    pattern: /\bACME-\d{4,6}\b/g,
    default: true,
    validate: () => {
      policy.redact(inner);
      policy.redact('pro');
      return true;
    },
  };
  // First in the list, so the inner scans happen before the outer one has
  // checked any other detector.
  policy = compilePolicy({ detectors: [ticket, ...DETECTORS] });
  const plain = compilePolicy({ detectors: [{ ...ticket, validate: () => true }, ...DETECTORS] });
  const text = 'ACME-1234 failed for ada@example.com with ghp_' + 'a'.repeat(36) + ' and sk_live_' + 'c'.repeat(24);
  assert.equal(policy.redact(text), plain.redact(text));
  assert.deepEqual(
    policy.scan(text).map((f) => f.detector),
    plain.scan(text).map((f) => f.detector),
  );
  assert.equal(policy.redact(text), '*** failed for a***@*** with ghp_*** and sk_live_***');
});
