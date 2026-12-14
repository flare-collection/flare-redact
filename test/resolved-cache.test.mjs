import { test } from 'node:test';
import assert from 'node:assert/strict';

// One-off calls keep the detector list for each option set. Loading the full
// build after the lite one adds entity recognition, so a list kept from the
// lite build must not be reused: `strict` then includes the entity detectors.
test('a kept detector list is dropped when entity support arrives', async () => {
  const lite = await import('../dist/lite.js');
  const text = 'Yesterday Alice Johnson called about the invoice.';
  const before = lite.redact(text, { preset: 'strict' });
  assert.match(before, /Alice Johnson/);
  const full = await import('../dist/index.js');
  const after = full.redact(text, { preset: 'strict' });
  assert.doesNotMatch(after, /Alice Johnson/);
  assert.equal(lite.redact(text, { preset: 'strict' }), after);
});
