/**
 * Facts about a regular expression that let scanString skip it without
 * running it, and without changing what is found:
 *
 * - `minLength`: the shortest text it can match, in UTF-16 code units. A
 *   string shorter than this cannot hold a match.
 * - `required`: character sets every match must draw from. Each set is a
 *   superset of what one mandatory atom of the pattern can match, so a string
 *   with no character from one of the sets cannot hold a match either.
 * - `pairs`: the same for two characters side by side. `ghp_` needs `g`
 *   directly followed by `h`; prose is full of both letters, but rarely of
 *   that pair. Pairs are kept as buckets of a small hash table, so two pairs
 *   can share a bucket: that only lets a string through, never skips one.
 *
 * All of them are worked out cautiously. Every atom counts as at most one
 * code unit; lookarounds, anchors and backreferences count as nothing and
 * require nothing; a character set that could match something outside ASCII
 * carries the NON_ASCII bit, which any non-ASCII character in the string
 * satisfies; and anything the parser does not recognise (the `v` flag, inline
 * modifiers, a malformed pattern) gives no bounds at all, so the gate never
 * skips a detector that could match.
 */

/** A set of characters: bits 0 to 127 are ASCII, bit 128 is any non-ASCII character. */
export type CharSet = Int32Array;
/** A set of pair buckets (see pairBucket), as a bitset. */
export type PairSet = Int32Array;
/** The same set as a list of bucket numbers, which is quicker to test. */
export type PairList = Uint16Array;

export interface RegexBounds {
  minLength: number;
  required: CharSet[];
  pairs: PairList[];
}

/** What scanString needs to know about a string to apply the bounds. */
export interface TextProfile {
  length: number;
  chars: CharSet;
  /** Undefined for long strings, where nearly every bucket is taken anyway. */
  pairs: PairSet | undefined;
}

const WORDS = 5;
const NON_ASCII = 128;
const PAIR_BITS = 10;
const PAIR_WORDS = (1 << PAIR_BITS) / 32;
/** Pairs are only collected for strings up to this length. */
const PAIR_TEXT_LIMIT = 4096;
/** At most this many sets of each kind are kept per pattern, the narrowest first. */
const MAX_REQUIRED = 4;
/** A character set wider than this filters almost nothing, so it is not kept. */
const MAX_SET_SIZE = 96;
/** A pair requirement with more pairs than this is not kept. */
const MAX_PAIRS = 64;

const NONE: RegexBounds = { minLength: 0, required: [], pairs: [] };

export function regexBounds(re: RegExp): RegexBounds {
  if (re.flags.includes('v')) return NONE;
  try {
    const parser = new Parser(re.source, re.flags.includes('u'), re.flags.includes('i'));
    const node = parser.alternation();
    if (!parser.done()) return NONE;
    const required = narrowest(requiredSets(node), MAX_SET_SIZE);
    const pairs = narrowest(requiredPairs(node), MAX_PAIRS).map(bucketList);
    return { minLength: minLength(node), required, pairs };
  } catch {
    return NONE;
  }
}

function narrowest(sets: Int32Array[], maxSize: number): Int32Array[] {
  return sets
    .map((set) => ({ set, size: setSize(set) }))
    .filter(({ size }) => size > 0 && size <= maxSize)
    .sort((a, b) => a.size - b.size)
    .slice(0, MAX_REQUIRED)
    .map(({ set }) => set);
}

/** The bucket of the pair `a` then `b` (both classes, 0 to 128). */
function pairBucket(a: number, b: number): number {
  return (a * 31 + b) & ((1 << PAIR_BITS) - 1);
}

/** The characters `text` holds, and for a short string the pairs it holds. */
export function profileText(text: string): TextProfile {
  const profile: TextProfile = { length: 0, chars: new Int32Array(WORDS), pairs: new Int32Array(PAIR_WORDS) };
  fillProfile(profile, text);
  return profile;
}

/**
 * Fill a profile in place. Its arrays are cleared first, so one profile can
 * serve many strings: allocating two typed arrays per string costs more than
 * the scan they save.
 */
function fillProfile(profile: TextProfile, text: string): void {
  const length = text.length;
  profile.length = length;
  const pairs = length <= PAIR_TEXT_LIMIT ? (profile.pairs ?? new Int32Array(PAIR_WORDS)) : undefined;
  if (pairs) pairs.fill(0);
  profile.pairs = pairs;
  let c0 = 0;
  let c1 = 0;
  let c2 = 0;
  let c3 = 0;
  let c4 = 0;
  let prev = -1;
  for (let i = 0; i < length; i++) {
    let c = text.charCodeAt(i);
    if (c >= 128) {
      c = NON_ASCII;
      c4 = 1;
    } else if (c < 32) c0 |= 1 << c;
    else if (c < 64) c1 |= 1 << (c - 32);
    else if (c < 96) c2 |= 1 << (c - 64);
    else c3 |= 1 << (c - 96);
    if (pairs !== undefined && prev >= 0) {
      const b = (prev * 31 + c) & ((1 << PAIR_BITS) - 1); // pairBucket, inlined
      pairs[b >> 5]! |= 1 << (b & 31);
    }
    prev = c;
  }
  const chars = profile.chars;
  chars[0] = c0;
  chars[1] = c1;
  chars[2] = c2;
  chars[3] = c3;
  chars[4] = c4;
}

/** One string's profile plus, when the index was used, which patterns may match it. */
export interface Scan extends TextProfile {
  /** Undefined when every pattern has to be tested. */
  marks: Uint8Array | undefined;
}

interface PooledScan extends Scan {
  allMarks: Uint8Array;
}

/**
 * An index over many patterns' bounds, so a string finds the few patterns it
 * could match without testing each one. Each pattern is filed under one of
 * its own requirements (its narrowest pair set, else its narrowest character
 * set): a string that lacks every member of that requirement fails mayMatch
 * for the pattern anyway, so leaving it unmarked changes nothing.
 */
export class BoundsIndex {
  private readonly size: number;
  private readonly always: number[] = [];
  /** Dense lists, indexed by pair bucket and by character class. */
  private readonly byPair: number[][] = Array.from({ length: PAIR_WORDS * 32 }, () => NO_ENTRIES);
  private readonly byChar: number[][] = Array.from({ length: WORDS * 32 }, () => NO_ENTRIES);
  private readonly anyPair: boolean;
  private readonly anyChar: boolean;
  /** One reusable scan. A scan started while it is in use (from a callback) gets its own. */
  private pooled: PooledScan | undefined;
  private pooledBusy = false;

  constructor(all: readonly RegexBounds[]) {
    this.size = all.length;
    all.forEach((bounds, i) => {
      const pairs = bounds.pairs[0];
      const chars = bounds.required[0];
      if (pairs) {
        for (const b of pairs) file(this.byPair, b, i);
      } else if (chars) {
        for (let c = 0; c <= NON_ASCII; c++) if ((chars[c >> 5]! & (1 << (c & 31))) !== 0) file(this.byChar, c, i);
      } else {
        this.always.push(i);
      }
    });
    this.anyPair = this.byPair.some((list) => list.length > 0);
    this.anyChar = this.byChar.some((list) => list.length > 0);
  }

  /**
   * Profile `text`, and with `useIndex` mark the patterns it may match.
   * Pass the result to end() when done with it.
   */
  begin(text: string, useIndex: boolean): Scan {
    let scan: PooledScan;
    if (!this.pooledBusy) {
      this.pooledBusy = true;
      scan = this.pooled ??= newScan(this.size);
    } else {
      scan = newScan(this.size);
    }
    fillProfile(scan, text);
    scan.marks = undefined;
    if (useIndex && scan.pairs) {
      const marks = scan.allMarks;
      marks.fill(0);
      for (const i of this.always) marks[i] = 1;
      if (this.anyPair) markBits(scan.pairs, this.byPair, marks);
      if (this.anyChar) markBits(scan.chars, this.byChar, marks);
      scan.marks = marks;
    }
    return scan;
  }

  end(scan: Scan): void {
    if (scan === this.pooled) this.pooledBusy = false;
  }
}

function newScan(size: number): PooledScan {
  return {
    length: 0,
    chars: new Int32Array(WORDS),
    pairs: new Int32Array(PAIR_WORDS),
    marks: undefined,
    allMarks: new Uint8Array(size),
  };
}

const NO_ENTRIES: number[] = [];

function file(index: number[][], key: number, i: number): void {
  if (index[key] === NO_ENTRIES) index[key] = [i];
  else index[key]!.push(i);
}

function markBits(bits: Int32Array, index: readonly number[][], marks: Uint8Array): void {
  for (let w = 0; w < bits.length; w++) {
    let v = bits[w]!;
    while (v !== 0) {
      const low = v & -v;
      const list = index[w * 32 + 31 - Math.clz32(low)]!;
      for (let k = 0; k < list.length; k++) marks[list[k]!] = 1;
      v ^= low;
    }
  }
}

function bucketList(set: PairSet): PairList {
  const out: number[] = [];
  for (let w = 0; w < PAIR_WORDS; w++) {
    const word = set[w]!;
    if (word === 0) continue;
    for (let bit = 0; bit < 32; bit++) if ((word & (1 << bit)) !== 0) out.push(w * 32 + bit);
  }
  return Uint16Array.from(out);
}

/** Whether `text` could hold a match, as far as the bounds tell. */
export function mayMatch(bounds: RegexBounds, text: TextProfile): boolean {
  if (text.length < bounds.minLength) return false;
  const pairs = text.pairs;
  if (pairs) {
    const lists = bounds.pairs;
    for (let j = 0; j < lists.length; j++) {
      const list = lists[j]!;
      let hit = false;
      for (let i = 0; i < list.length; i++) {
        const b = list[i]!;
        if ((pairs[b >> 5]! & (1 << (b & 31))) !== 0) {
          hit = true;
          break;
        }
      }
      if (!hit) return false;
    }
  }
  const chars = text.chars;
  const sets = bounds.required;
  for (let j = 0; j < sets.length; j++) {
    const set = sets[j]!;
    if (
      ((chars[0]! & set[0]!) | (chars[1]! & set[1]!) | (chars[2]! & set[2]!) | (chars[3]! & set[3]!) |
        (chars[4]! & set[4]!)) === 0
    ) {
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------

type Node =
  | { kind: 'chars'; set: CharSet }
  /** Matches no characters: an anchor, a word boundary or a lookaround. */
  | { kind: 'empty' }
  /** A backreference: any number of characters, unknown. */
  | { kind: 'gap' }
  | { kind: 'seq'; items: Array<{ node: Node; min: number }> }
  | { kind: 'alt'; branches: Node[] };

const EMPTY: Node = { kind: 'empty' };
const GAP: Node = { kind: 'gap' };

function minLength(node: Node): number {
  switch (node.kind) {
    case 'chars':
      return 1;
    case 'empty':
    case 'gap':
      return 0;
    case 'seq':
      return node.items.reduce((sum, item) => sum + item.min * minLength(item.node), 0);
    case 'alt':
      return Math.min(...node.branches.map(minLength));
  }
}

/** Sets that every match must take a character from (a conjunction). */
function requiredSets(node: Node): CharSet[] {
  switch (node.kind) {
    case 'chars':
      return [node.set];
    case 'empty':
    case 'gap':
      return [];
    case 'seq':
      return node.items.flatMap((item) => (item.min >= 1 ? requiredSets(item.node) : []));
    case 'alt':
      return unionOfBranches(node.branches, requiredSets, WORDS);
  }
}

/**
 * A match goes through one branch, so it holds something from that branch's
 * narrowest set: the union of those covers every branch. No set when a
 * branch has none.
 */
function unionOfBranches(branches: Node[], sets: (node: Node) => Int32Array[], words: number): Int32Array[] {
  const union = new Int32Array(words);
  for (const branch of branches) {
    const own = sets(branch);
    if (!own.length) return [];
    let best = own[0]!;
    let bestSize = setSize(best);
    for (let k = 1; k < own.length; k++) {
      const size = setSize(own[k]!);
      if (size < bestSize) {
        best = own[k]!;
        bestSize = size;
      }
    }
    for (let w = 0; w < words; w++) union[w]! |= best[w]!;
  }
  return [union];
}

/** The characters a match of `node` can start with, when it always starts with one. */
function firstChars(node: Node): CharSet | undefined {
  switch (node.kind) {
    case 'chars':
      return node.set;
    case 'empty':
    case 'gap':
      return undefined;
    case 'seq': {
      const item = node.items.find((it) => it.node.kind !== 'empty');
      return item && item.min >= 1 ? firstChars(item.node) : undefined;
    }
    case 'alt':
      return unionChars(node.branches.map(firstChars));
  }
}

/** The characters a match of `node` can end with, when it always ends with one. */
function lastChars(node: Node): CharSet | undefined {
  switch (node.kind) {
    case 'chars':
      return node.set;
    case 'empty':
    case 'gap':
      return undefined;
    case 'seq': {
      let k = node.items.length - 1;
      while (k >= 0 && node.items[k]!.node.kind === 'empty') k--;
      const item = node.items[k];
      return item && item.min >= 1 ? lastChars(item.node) : undefined;
    }
    case 'alt':
      return unionChars(node.branches.map(lastChars));
  }
}

function unionChars(sets: Array<CharSet | undefined>): CharSet | undefined {
  const out = new Int32Array(WORDS);
  for (const set of sets) {
    if (!set) return undefined;
    for (let w = 0; w < WORDS; w++) out[w]! |= set[w]!;
  }
  return out;
}

function members(set: CharSet): number[] {
  const out: number[] = [];
  for (let w = 0; w < WORDS; w++) {
    const word = set[w]!;
    if (word === 0) continue;
    for (let bit = 0; bit < 32; bit++) if ((word & (1 << bit)) !== 0) out.push(w * 32 + bit);
  }
  return out;
}

/** Pair sets every match must hold one pair from (a conjunction). */
function requiredPairs(node: Node): PairSet[] {
  switch (node.kind) {
    case 'chars':
    case 'empty':
    case 'gap':
      return [];
    case 'alt':
      return unionOfBranches(node.branches, requiredPairs, PAIR_WORDS);
    case 'seq': {
      const out: PairSet[] = [];
      for (const item of node.items) if (item.min >= 1) out.push(...requiredPairs(item.node));
      // Two mandatory items with only zero-width items between them: the last
      // character of one is directly followed by the first of the next.
      const items = node.items.filter((it) => it.node.kind !== 'empty');
      for (let i = 0; i + 1 < items.length; i++) {
        const a = items[i]!;
        const b = items[i + 1]!;
        if (a.min < 1 || b.min < 1) continue;
        const left = lastChars(a.node);
        if (!left) continue;
        const right = firstChars(b.node);
        if (!right || setSize(left) * setSize(right) > MAX_PAIRS) continue;
        const ls = members(left);
        const rs = members(right);
        const set = new Int32Array(PAIR_WORDS);
        for (const x of ls) {
          for (const y of rs) {
            const bucket = pairBucket(x, y);
            set[bucket >> 5]! |= 1 << (bucket & 31);
          }
        }
        out.push(set);
      }
      return out;
    }
  }
}

function setSize(set: Int32Array): number {
  let n = 0;
  for (let w = 0; w < set.length; w++) {
    let v = set[w]!;
    while (v) {
      v &= v - 1;
      n++;
    }
  }
  return n;
}

function fullSet(): CharSet {
  const set = new Int32Array(WORDS).fill(-1);
  set[4] = 1;
  return set;
}

function addChar(set: CharSet, code: number): void {
  if (code < 128) set[code >> 5]! |= 1 << (code & 31);
  else set[4] = 1;
}

function addRange(set: CharSet, from: number, to: number): void {
  for (let c = from; c <= Math.min(to, 127); c++) addChar(set, c);
  if (to >= 128) set[4] = 1;
}

function hasChar(set: CharSet, code: number): boolean {
  return (set[code >> 5]! & (1 << (code & 31))) !== 0;
}

function complement(set: CharSet): CharSet {
  const out = new Int32Array(WORDS);
  for (let w = 0; w < 4; w++) out[w] = ~set[w]!;
  out[4] = 1; // a negated set always matches some non-ASCII character
  return out;
}

const DIGITS = (() => {
  const s = new Int32Array(WORDS);
  addRange(s, 0x30, 0x39);
  return s;
})();
const WORD = (() => {
  const s = new Int32Array(WORDS);
  addRange(s, 0x30, 0x39);
  addRange(s, 0x41, 0x5a);
  addRange(s, 0x61, 0x7a);
  addChar(s, 0x5f);
  return s;
})();
const SPACE = (() => {
  const s = new Int32Array(WORDS);
  for (const c of [0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20]) addChar(s, c);
  s[4] = 1;
  return s;
})();

class Parser {
  private i = 0;

  constructor(
    private readonly src: string,
    private readonly unicode: boolean,
    private readonly ignoreCase: boolean,
  ) {}

  done(): boolean {
    return this.i === this.src.length;
  }

  /** a|b|c */
  alternation(): Node {
    const branches = [this.sequence()];
    while (this.src[this.i] === '|') {
      this.i++;
      branches.push(this.sequence());
    }
    return branches.length === 1 ? branches[0]! : { kind: 'alt', branches };
  }

  /** Atoms with their quantifiers, up to `|`, `)` or the end. */
  private sequence(): Node {
    const items: Array<{ node: Node; min: number }> = [];
    while (this.i < this.src.length) {
      const c = this.src[this.i];
      if (c === '|' || c === ')') break;
      const node = this.atom();
      items.push({ node, min: this.quantifier() });
    }
    return { kind: 'seq', items };
  }

  /** The minimum repeat count of the quantifier after an atom (1 when none). */
  private quantifier(): number {
    const c = this.src[this.i];
    let min = 1;
    if (c === '*' || c === '?') {
      this.i++;
      min = 0;
    } else if (c === '+') {
      this.i++;
    } else if (c === '{') {
      const m = /^\{(\d+)(?:,(\d*))?\}/.exec(this.src.slice(this.i));
      if (!m) {
        if (this.unicode) throw new Error('bad quantifier');
        return 1; // a literal `{`, read as an atom by the next call
      }
      this.i += m[0].length;
      min = Number(m[1]);
    } else {
      return 1;
    }
    if (this.src[this.i] === '?') this.i++; // lazy
    return min;
  }

  private chars(set: CharSet): Node {
    return { kind: 'chars', set: this.caseClosed(set) };
  }

  /**
   * Under the `i` flag a letter also matches its other case, and a few
   * non-ASCII characters fold to ASCII letters (the Kelvin sign to `k`, the
   * long s to `s`), so a set with letters also takes NON_ASCII, and a set
   * with non-ASCII characters may match any letter.
   */
  private caseClosed(set: CharSet): CharSet {
    if (!this.ignoreCase) return set;
    if (set[4]) {
      const out = Int32Array.from(set);
      addRange(out, 0x41, 0x5a);
      addRange(out, 0x61, 0x7a);
      return out;
    }
    const out = Int32Array.from(set);
    let letters = false;
    for (let c = 0x41; c <= 0x5a; c++) {
      if (hasChar(set, c) || hasChar(set, c + 32)) {
        addChar(out, c);
        addChar(out, c + 32);
        letters = true;
      }
    }
    if (letters) out[4] = 1;
    return out;
  }

  private atom(): Node {
    const c = this.src[this.i] ?? '';
    if (c === '^' || c === '$') {
      this.i++;
      return EMPTY;
    }
    if (c === '(') return this.group();
    if (c === '[') return this.chars(this.charClass());
    if (c === '\\') return this.escape();
    if (c === '.') {
      this.i++;
      return { kind: 'chars', set: fullSet() };
    }
    if (c === '*' || c === '+' || c === '?' || c === ')' || c === ']' && this.unicode) {
      throw new Error('unexpected token');
    }
    if (c === '{') {
      // Outside `u` mode a `{` that is not a quantifier is a literal.
      if (this.unicode || /^\{\d+(?:,\d*)?\}/.test(this.src.slice(this.i))) throw new Error('bad quantifier');
    }
    const code = this.src.charCodeAt(this.i);
    // In `u` mode a surrogate pair is one atom, so a quantifier after it
    // applies to both halves.
    if (this.unicode && code >= 0xd800 && code <= 0xdbff) {
      const low = this.src.charCodeAt(this.i + 1);
      if (low >= 0xdc00 && low <= 0xdfff) {
        this.i += 2;
        return this.literal(0x10000);
      }
    }
    this.i++;
    return this.literal(code);
  }

  private literal(code: number): Node {
    const set = new Int32Array(WORDS);
    addChar(set, code);
    return this.chars(set);
  }

  private group(): Node {
    this.i++; // (
    let lookaround = false;
    if (this.src[this.i] === '?') {
      const rest = this.src.slice(this.i, this.i + 3);
      if (rest.startsWith('?:')) this.i += 2;
      else if (rest.startsWith('?=') || rest.startsWith('?!')) {
        this.i += 2;
        lookaround = true;
      } else if (rest === '?<=' || rest === '?<!') {
        this.i += 3;
        lookaround = true;
      } else if (rest.startsWith('?<')) {
        const end = this.src.indexOf('>', this.i);
        if (end < 0) throw new Error('bad group name');
        this.i = end + 1;
      } else {
        throw new Error('unsupported group'); // inline modifiers and anything newer
      }
    }
    const inner = this.alternation();
    if (this.src[this.i] !== ')') throw new Error('unclosed group');
    this.i++;
    return lookaround ? EMPTY : inner;
  }

  /** `[...]`, as the set of characters it can match (before case closure). */
  private charClass(): CharSet {
    this.i++; // [
    let negated = false;
    if (this.src[this.i] === '^') {
      negated = true;
      this.i++;
    }
    const set = new Int32Array(WORDS);
    while (this.i < this.src.length) {
      if (this.src[this.i] === ']') {
        this.i++;
        return negated ? complement(set) : set;
      }
      const from = this.classAtom(set);
      if (from === undefined) continue; // a class escape such as \d, already added
      if (this.src[this.i] === '-' && this.src[this.i + 1] !== ']' && this.i + 1 < this.src.length) {
        this.i++; // -
        const to = this.classAtom(set);
        if (to === undefined) {
          // `[a-\d]` outside `u` mode: `a`, `-` and the class. Keep it wide.
          addChar(set, from);
          addChar(set, 0x2d);
          continue;
        }
        if (to < from) throw new Error('bad range');
        addRange(set, from, to);
      } else {
        addChar(set, from);
      }
    }
    throw new Error('unclosed class');
  }

  /**
   * One class member. Returns its code point, or undefined when it was a
   * class escape (\d, \w, \s and the rest) that has already been added.
   */
  private classAtom(set: CharSet): number | undefined {
    const c = this.src[this.i];
    if (c !== '\\') {
      const code = this.src.charCodeAt(this.i);
      if (this.unicode && code >= 0xd800 && code <= 0xdbff) {
        const low = this.src.charCodeAt(this.i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          this.i += 2;
          return 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
        }
      }
      this.i++;
      return code;
    }
    const next = this.src[this.i + 1];
    if (next === undefined) throw new Error('trailing backslash');
    const shorthand = this.shorthand(next);
    if (shorthand) {
      this.i += 2;
      for (let w = 0; w < WORDS; w++) set[w]! |= shorthand[w]!;
      return undefined;
    }
    if (next === 'p' || next === 'P') {
      const end = this.src.indexOf('}', this.i);
      if (end < 0) throw new Error('bad property escape');
      this.i = end + 1;
      const all = fullSet();
      for (let w = 0; w < WORDS; w++) set[w]! |= all[w]!;
      return undefined;
    }
    if (next === 'b') {
      this.i += 2;
      return 0x08; // backspace inside a class
    }
    const code = this.escapedCode();
    if (code === undefined) {
      // Not something we model: let the class match anything.
      const all = fullSet();
      for (let w = 0; w < WORDS; w++) set[w]! |= all[w]!;
      return undefined;
    }
    return code;
  }

  /** \d \D \w \W \s \S as sets, or undefined for any other letter. */
  private shorthand(letter: string): CharSet | undefined {
    switch (letter) {
      case 'd':
        return DIGITS;
      case 'D':
        return complement(DIGITS);
      case 'w': {
        // With `u` and `i` together, \w also matches the Kelvin sign and the long s.
        if (this.unicode && this.ignoreCase) {
          const s = Int32Array.from(WORD);
          s[4] = 1;
          return s;
        }
        return WORD;
      }
      case 'W':
        return complement(WORD);
      case 's':
        return SPACE;
      case 'S':
        return complement(new Int32Array(WORDS));
      default:
        return undefined;
    }
  }

  /**
   * The character an escape stands for, moving past it. Undefined (after
   * moving past it) when it is not a single known character.
   */
  private escapedCode(): number | undefined {
    const next = this.src[this.i + 1]!;
    const hex = (from: number, len: number): number | undefined => {
      const digits = this.src.slice(from, from + len);
      return new RegExp(`^[0-9A-Fa-f]{${len}}$`).test(digits) ? parseInt(digits, 16) : undefined;
    };
    if (next === 'u' && this.src[this.i + 2] === '{') {
      const end = this.src.indexOf('}', this.i);
      if (end < 0) throw new Error('bad code point escape');
      const code = parseInt(this.src.slice(this.i + 3, end), 16);
      this.i = end + 1;
      return Number.isNaN(code) ? undefined : code;
    }
    if (next === 'u') {
      const code = hex(this.i + 2, 4);
      if (code !== undefined) {
        this.i += 6;
        return code;
      }
    }
    if (next === 'x') {
      const code = hex(this.i + 2, 2);
      if (code !== undefined) {
        this.i += 4;
        return code;
      }
    }
    if (next === 'c' && /[A-Za-z]/.test(this.src[this.i + 2] ?? '')) {
      const code = this.src.charCodeAt(this.i + 2) % 32;
      this.i += 3;
      return code;
    }
    const controls: Record<string, number> = { t: 0x09, n: 0x0a, v: 0x0b, f: 0x0c, r: 0x0d };
    if (next in controls) {
      this.i += 2;
      return controls[next];
    }
    if (next === '0' && !/[0-9]/.test(this.src[this.i + 2] ?? '')) {
      this.i += 2;
      return 0;
    }
    this.i += 2;
    // An escaped punctuation character stands for itself.
    if (/[\^$\\.*+?()[\]{}|/\-:=!<>,'"#&%@~`;_ ]/.test(next)) return next.charCodeAt(0);
    return undefined;
  }

  private escape(): Node {
    const next = this.src[this.i + 1];
    if (next === undefined) throw new Error('trailing backslash');
    // Word boundaries match no characters.
    if (next === 'b' || next === 'B') {
      this.i += 2;
      return EMPTY;
    }
    // Backreferences can match the empty string.
    if (next === 'k' && this.src[this.i + 2] === '<') {
      const end = this.src.indexOf('>', this.i);
      if (end < 0) throw new Error('bad backreference');
      this.i = end + 1;
      return GAP;
    }
    if (next >= '1' && next <= '9') {
      this.i += 2;
      while (/[0-9]/.test(this.src[this.i] ?? '')) this.i++;
      return GAP;
    }
    const shorthand = this.shorthand(next);
    if (shorthand) {
      this.i += 2;
      return this.chars(shorthand);
    }
    if (next === 'p' || next === 'P') {
      const end = this.src.indexOf('}', this.i);
      if (end < 0) throw new Error('bad property escape');
      this.i = end + 1;
      return { kind: 'chars', set: fullSet() };
    }
    const code = this.escapedCode();
    if (code === undefined) return { kind: 'chars', set: fullSet() };
    const set = new Int32Array(WORDS);
    addChar(set, code);
    return this.chars(set);
  }
}
