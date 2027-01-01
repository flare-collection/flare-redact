import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redact, scan, isClean } from '../dist/index.js';

const opts = { only: ['phone'] };

test('phone catches E.164, formatted international, parenthesized, and trunk-0 numbers', () => {
  const numbers = [
    '+994501234567',
    '+90 532 123 45 67',
    '+1 (415) 555-2671',
    '(555) 123-4567',
    '0532 123 45 67',
    '0044 20 7946 0958',
  ];
  for (const n of numbers) {
    const [finding] = scan(`call ${n} today`, opts);
    assert.equal(finding?.detector, 'phone', n);
    assert.equal(redact(`call ${n} today`, opts).includes(n), false, n);
  }
});

test('phone never fires on dates, versions, or bare digit runs', () => {
  const clean = [
    'released 2026.07.24 build',
    'deadline 07.24.2026 noted',
    'invoice 2026-07-24-0001',
    'id 123456789 assigned',
    'v2.10.4567 deployed',
  ];
  for (const text of clean) {
    assert.ok(isClean(text, opts), text);
  }
});

test('phone stays opt-in and masks with a short hint', () => {
  assert.ok(isClean('call +994501234567'));
  assert.equal(redact('call +994501234567', opts), 'call +99***');
  assert.equal(redact('call (555) 123-4567', opts), 'call (5***');
});

const numbers = [
  '+14155550132', '+1 (415) 555-0132', '+447911123456', '+44 7911 123456', '+44 (0)20 7946 0958',
  '+919876543210', '+91 98765 43210', '+4915123456789', '+49 151 23456789', '+33 6 12 34 56 78',
  '+994 50 123 45 67', '+90 532 123 45 67', '+86 138 0013 8000', '+55 11 91234-5678', '+62 812-3456-7890',
  '+971 4 123 4567', '+32 2 123 45 67', '(555) 123-4567', '020 7946 0958', '06 12 34 56 78',
];

test('a number is masked whole whatever follows it in the line', () => {
  const tails = ['', ' now', ' 2027-01-01T10:00:00Z', '\n2027-01-01 10:00', ' 01.02.2027', ' 1735689600', ' 1735689600123', ' 123456', ' 200 15ms', '\t12\t99', ' 10.0.0.1'];
  for (const n of numbers) {
    for (const tail of tails) {
      const text = `x ${n}${tail}`;
      const [finding] = scan(text, { ...opts, includeValues: true });
      assert.equal(finding?.value, n, JSON.stringify(text));
      assert.ok(redact(text, opts).endsWith(tail), JSON.stringify(text));
    }
  }
});

test('the seconds of a time and the cents of an amount do not start a number', () => {
  const [finding] = scan('10:00:00 06 12 34 56 78', { ...opts, includeValues: true });
  assert.equal(finding?.value, '06 12 34 56 78');
  assert.ok(isClean('Deposit 5,150.00\n2022-04-03 10:18:47 Withdrawal', opts));
});
