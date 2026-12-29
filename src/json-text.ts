// JSON held in text: a log line, a request body, a file. A mask is not a JSON
// number, so where one takes the place of a number it needs quotes (SPEC §7).

/** True when `text` is a complete JSON object or array. */
export function isJsonDocument(text: string): boolean {
  const first = text.trimStart()[0];
  if (first !== '{' && first !== '[') return false;
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

export interface JsonNumber {
  start: number;
  end: number;
  /** The quote that opens and closes a string here: `"`, or `\"` in JSON inside a string. */
  quote: string;
}

const NUMBER = /-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const WHOLE_NUMBER = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/;
/** No JSON number worth masking is longer; it bounds the look back from each finding. */
const LONGEST_NUMBER = 64;

const isSpace = (ch: string | undefined): boolean => ch === ' ' || ch === '\n' || ch === '\r' || ch === '\t';
const isNumberChar = (ch: string | undefined): boolean =>
  ch !== undefined && ((ch >= '0' && ch <= '9') || ch === '-' || ch === '+' || ch === '.' || ch === 'e' || ch === 'E');

/**
 * The bare number that holds position `at`, when it is the value of a JSON
 * member (`"pan": 4111…` before `,`, `}` or `]`) or the first element of an array
 * that is. With `inArray`, any array element counts, when that callback says the
 * position is in one.
 */
export function jsonNumberAt(text: string, at: number, inArray?: (start: number) => boolean): JsonNumber | undefined {
  let start = at;
  while (start > 0 && isNumberChar(text[start - 1])) {
    if (at - start >= LONGEST_NUMBER) return undefined;
    start--;
  }
  NUMBER.lastIndex = start;
  const match = NUMBER.exec(text);
  if (!match || start + match[0].length <= at) return undefined;
  const end = start + match[0].length;
  let next = end;
  while (isSpace(text[next])) next++;
  if (text[next] !== ',' && text[next] !== '}' && text[next] !== ']') return undefined;
  let before = start - 1;
  while (isSpace(text[before])) before--;
  const previous = text[before];
  while (text[before] === '[' || isSpace(text[before])) before--;
  if (text[before] === ':') {
    before--;
    while (isSpace(text[before])) before--;
    if (text[before] !== '"') return undefined;
    if (text[before - 1] !== '\\') return { start, end, quote: '"' };
    return text[before - 2] === '\\' ? undefined : { start, end, quote: '\\"' };
  }
  if ((previous === '[' || previous === ',') && inArray?.(start)) return { start, end, quote: '"' };
  return undefined;
}

/**
 * An `inArray` for `jsonNumberAt`: the text is a JSON document and the position
 * is outside its strings. Ask from left to right; the text is parsed at most
 * once, and only when a number after `[` or `,` was found.
 */
export function arrayPositions(text: string): (start: number) => boolean {
  let document: boolean | undefined;
  let scanned = 0;
  let inString = false;
  return (start) => {
    document ??= isJsonDocument(text);
    if (!document) return false;
    for (; scanned < start; scanned++) {
      if (text[scanned] === '"') inString = !inString;
      else if (inString && text[scanned] === '\\') scanned++;
    }
    return !inString;
  };
}

/** Whether `text` can stand in JSON without quotes, as a surrogate number can. */
export const isJsonNumber = (text: string): boolean => WHOLE_NUMBER.test(text);

/**
 * An unquoted value runs up to white space, a quote or a comma, so in
 * `{"password":12345678}` it takes the bracket along. Where what comes before
 * the brackets is the number of a JSON member, the finding ends with it.
 */
export function endOfJsonNumber(
  text: string,
  start: number,
  end: number,
  keep: (value: string) => readonly [string, string] | undefined,
): number {
  // JSON inside a string: the quote that closes the string came along too.
  const brackets = text[end - 1] === '"' ? end - 1 : end;
  let cut = brackets;
  while (cut > start && (text[cut - 1] === '}' || text[cut - 1] === ']')) cut--;
  if (cut === brackets) return end;
  const kept = keep(text.slice(start, cut));
  if (!kept) return end;
  const at = start + kept[0].length;
  const number = jsonNumberAt(text, at);
  return number && number.start === at && number.end === cut ? cut : end;
}
