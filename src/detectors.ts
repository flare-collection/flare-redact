import { assignmentPattern, NON_SECRET_TOKEN_ASSIGNMENT_RE } from './i18n.js';
import { LOCALE_DETECTORS } from './locales.js';
import { EXTRA_DETECTORS } from './extra.js';

export { SECRET_KEYWORDS, MULTILANG_KEY_SET, SENSITIVE_KEY_RE, NON_SECRET_TOKEN_KEY_RE, isSensitiveKeyName } from './i18n.js';

export interface Detector {
  id: string;
  label: string;
  why: string;
  pattern: RegExp;
  validate?: (match: string) => boolean;
  mask?: (match: string) => string;
  default: boolean;
  /** Group labels — e.g. `["pii","id","tr"]` — so `enable`/`disable` can target a set. */
  tags?: string[];
  /** Privacy impact used to resolve overlapping detections. */
  risk?: 'low' | 'medium' | 'high' | 'critical';
  /** Explicit overlap priority. Higher-priority findings win. */
  priority?: number;
  /** Capture group containing the sensitive value when the full match includes context. */
  capture?: number;
  /**
   * For a match that carries context, such as `password=` or `Bearer `: the
   * text before and after the secret, which every replacement but the mask
   * keeps (the label, hash, pseudonym and surrogate modes, and vault
   * placeholders). Undefined when the whole match is the secret.
   */
  keep?: (match: string) => readonly [prefix: string, suffix: string] | undefined;
  /** Starting confidence before contextual validation, from 0 to 1. */
  confidence?: number;
  /** Optional nearby evidence used to adjust confidence. */
  context?: {
    positive?: RegExp;
    negative?: RegExp;
    window?: number;
  };
  /**
   * Let the learned confidence model refine this detector's score when
   * `refineConfidence` is enabled. Use it on generic, format-only matchers that
   * over-fire on benign high-entropy text; leave it off for checksum-validated
   * detectors, which are already certain.
   */
  refine?: boolean;
  /** Cheap literal gate evaluated before the regular expression. */
  prefilter?: string[];
  /**
   * Characters the neighbours of the matched span may not be. This is the
   * portable form of `\b` and of a trailing negative lookahead: it works
   * identically in engines without lookaround (Go's RE2, Rust's regex), which is
   * what lets one detector pack drive every language. See `spec/SPEC.md` §3.1.
   */
  boundary?: {
    /** The character before the match must not be in this set. */
    before?: ReadonlySet<string>;
    /** The character after the match must not be in this set. */
    after?: ReadonlySet<string>;
  };
  /**
   * Discard the candidate when one of these matches the matched value. Compile
   * them anchored (`/^…/`) for the prefix semantics FRS-1 specifies.
   */
  reject?: RegExp[];
}

/**
 * `keep` for a detector whose mask is `$1***` or `$1***$2` over `re`: group 1
 * is the context before the secret, group 2 the context after it. Undefined
 * when the pattern does not split the match into context and a non-empty rest.
 */
export function contextKeeper(re: RegExp): (match: string) => readonly [string, string] | undefined {
  return (match) => {
    re.lastIndex = 0;
    const m = re.exec(match);
    if (!m) return undefined;
    const prefix = m[1] ?? '';
    const suffix = m[2] ?? '';
    if (prefix.length + suffix.length >= match.length) return undefined;
    if (!match.startsWith(prefix) || !match.endsWith(suffix)) return undefined;
    return [prefix, suffix];
  };
}

/** `[A-Za-z0-9_]`: the neighbours `\b` forbids, as a set for `boundary`. */
const WORD_CHARS: ReadonlySet<string> = new Set(
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_',
);

export function keepPrefix(n: number) {
  return (v: string): string => (v.length <= n ? '***' : v.slice(0, n) + '***');
}

export function keepLast(n: number) {
  return (v: string): string => {
    const digits = v.replace(/\D/g, '');
    const tail = digits.slice(-n);
    const groups = Math.max(0, Math.ceil((digits.length - n) / 4));
    return ('**** '.repeat(groups) + tail).trim();
  };
}

export function luhn(value: string): boolean {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (alt) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    alt = !alt;
  }
  return sum % 10 === 0;
}

export function entropy(s: string): number {
  // Counted over code points, frequencies and total alike (SPEC §3.3): dividing
  // by s.length would count an emoji twice in the total and once in its bucket.
  const freq = new Map<string, number>();
  let total = 0;
  for (const ch of s) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
    total++;
  }
  let e = 0;
  for (const n of freq.values()) {
    const p = n / total;
    e -= p * Math.log2(p);
  }
  return e;
}

/** @deprecated Non-cryptographic fingerprint retained only for compatibility. */
export function fnv1a(s: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

/**
 * Countries whose numbers have one length after the calling code (the mobile
 * length where landlines are shorter), by that length.
 */
const NATIONAL_LENGTHS: ReadonlyArray<readonly [length: number, callingCodes: string]> = [
  // Argentina puts a 9 before a mobile number, and Mexico used to put a 1.
  [10, '1|7|20|30|44|52[\\s.-]?1|52|54[\\s.-]?9|54|57|58|63|90|91|92|98|234|880|964'],
  // One digit longer: 1300 numbers in Australia, Hanoi and Ho Chi Minh City.
  [9, '27|31|32|33|34|36|40|41|46|48|51|61[\\s.(-]{0,2}1|61|66|84[\\s.(-]{0,2}2|84|94|212|213|233|251|254|255|256|351|353|375|380|420|421|886|962|966|971|972|992|994|995|996|998'],
  [8, '45|47|65|216|370|371|373|374|50[2-7]|852|853|965|968|973|974|993'],
];

/**
 * A phone number in international form (`+90 532 123 45 67`), with the area code
 * in parentheses (`(555) 123-4567`), or with a leading 0 (`0532 123 45 67`).
 * A bare run of digits never matches.
 *
 * The shapes with a known length come first. A log line often has a date or a
 * count right after the number, and a pattern that only says "groups of digits"
 * takes those in, ends up with too many digits and lets the number through. The
 * portable engines also keep the first alternative that matches and check the
 * neighbours afterwards, so every shape ends by taking its last run of digits
 * whole (`rest`).
 */
const PHONE = ((): string => {
  const sep = '[\\s.-]';
  const rest = '\\d{0,4}';
  const area = '(?:[\\s.-]\\(?|\\()';
  // +44 (0)20 ..., and the same slip without parentheses: +44 020 ...
  const trunk = '\\)?(?:[\\s.-]?\\(0\\)|[\\s.-]0)?';
  const code = `\\+[1-9]\\d{0,2}${trunk}`;
  const international = [
    '\\+[1-9]\\d{9,14}',
    // City numbers that are shorter than a mobile one: +971 4 123 4567, +32 2 123 45 67.
    `\\+(?:20|32|36|63|66|234|353|886|962|971|972)${sep}\\(?[1-9]\\)?${sep}\\d{3,4}${sep}(?:\\d{4}|\\d{2}${sep}\\d{2})${rest}`,
    ...NATIONAL_LENGTHS.map(
      ([length, codes]) => `\\+(?:${codes})${trunk}(?:[ \\t\\xa0.()-]{0,2}\\d){${length}}${rest}`,
    ),
    `${code}${sep}?\\d{9,13}`,
    `${code}${area}\\d{2,5}\\)?${sep}\\d{6,10}`,
    `\\+62${area}\\d{3}\\)?${sep}\\d{4}${sep}\\d{3}${rest}`,
    `\\+64${area}\\d{2}\\)?${sep}\\d{3}${sep}\\d{3}${rest}`,
    `${code}${area}0?[1-9]\\d{0,3}\\)?${sep}\\d{3,5}${sep}\\d{4}${rest}`,
    `\\+[1-9]\\d{0,2}${sep}?(?:\\(\\d{1,5}\\)${sep}?)?\\d{1,5}(?:${sep}?\\d{2,5}){1,4}`,
  ];
  const areaCode = [
    `\\(\\d{2,3}\\)${sep}?\\d{3,5}${sep}\\d{4}${rest}`,
    `\\(\\d{2,4}\\)${sep}?\\d{2,4}(?:${sep}\\d{2,4}){1,3}`,
  ];
  // Not 00 alone: in `10:00:00 06 12 34 56 78` that is the seconds, and in
  // `5,150.00` before a date the cents.
  const leadingZero = [
    `0[1-9]\\d{0,2}${sep}\\d{1,4}${sep}\\d{3,4}${sep}\\d{4}${rest}`,
    `\\d{2}${sep}\\d{4}${sep}\\d{4}${rest}`,
    `\\d{3}${sep}\\d{3}${sep}\\d{4}${rest}`,
    `\\d{4}${sep}\\d{3}${sep}\\d{3}${rest}`,
    `\\d{2,3}${sep}\\d{3}${sep}\\d{2}${sep}\\d{2}${rest}`,
    `[1-9](?:${sep}\\d{2}){4}${rest}`,
    `(?:[1-9]\\d{0,3}|0[1-9]|0\\d{2,3})(?:${sep}\\d{2,4}){2,4}`,
  ];
  return `(?:${[...international, ...areaCode].join('|')}|\\b0(?:${leadingZero.join('|')}))(?!\\d)`;
})();

/**
 * Words after a labelled name that are not part of it: "My name is Maria Garcia
 * and I ...", "Name: Maria Garcia Phone: ...". Lower case only for the small
 * words, because Will, May and Ma are names. They stay in the text.
 */
const AFTER_NAME =
  '[ \\t]+(?:and|but|from|with|who|is|was|are|has|have|for|at|please|my|born|lives|works' +
  '|pero|desde|que|vive|avec|qui|est|mais|con|che|ve|və|ilə|ama|amma' +
  '|[Aa]ddress|[Pp]hone|[Ee]-?mail|[Tt]el|[Mm]obile|DOB)';
const PERSON_MASK = new RegExp(`^()[\\s\\S]+?((?:${AFTER_NAME})*)$`);

/**
 * Phone candidates must carry 8–15 digits (E.164 bounds) and, for national
 * formats, must not end in a 19xx/20xx year — that rejects dotted dates like
 * `07.24.2026` while keeping real numbers.
 */
export function phoneValid(value: string): boolean {
  const digits = value.replace(/\D/g, '');
  if (digits.length < 8 || digits.length > 15) return false;
  if (!value.startsWith('+')) {
    if (digits.length < 9) return false;
    if (/(?:19|20)\d{2}$/.test(digits) && /[.\s-](?:19|20)\d{2}$/.test(value)) return false;
  }
  return true;
}


export const SENSITIVE_KEY_DETECTOR: Detector = {
  id: 'sensitive_key',
  label: 'Sensitive field',
  why: 'A value stored under a field name that is sensitive by convention.',
  pattern: /(?!)/,
  mask: () => '***',
  default: true,
};

export const SENSITIVE_PATH_DETECTOR: Detector = {
  id: 'sensitive_path',
  label: 'Redacted path',
  why: 'A value at a path the policy names in `paths`.',
  pattern: /(?!)/,
  mask: () => '***',
  default: true,
};

// The masks of the detectors whose match carries context: group 1 (and 2) is
// the key name, scheme or quotes that stay; the rest is the secret.
const AUTH_SCHEME_MASK = /^([\s\S]*[ \t])[^ \t]+$/u;
const URL_CREDENTIALS_MASK = /^([a-zA-Z][a-zA-Z0-9_+.-]{0,63}(?::\/\/[^:@\s/]*:|%3[Aa]%2[Ff]%2[Ff](?:[^%\s&#/@:]|%(?:[015-9A-Fa-f][0-9A-Fa-f]|2[0-9A-Ea-e]|3[0-9B-Fb-f]|4[1-9A-Fa-f]))*%3[Aa]))[\s\S]+(@|%40)$/;
const COOKIE_MASK = /^((?:set-)?cookie["']?[ \t]*:[ \t]*["']?)[\s\S]*?(["']?)$/i;
const ASSIGNMENT_MASK = /^([\s\S]*?(?:"\s*:\s*\[*|[:=]\s*)(?:\\"|["'])?)[\s\S]+?((?:\\"|["'])?)$/u;

/**
 * Every built-in detector except entity recognition, in priority order. The
 * public `DETECTORS` list appends the entity detectors (see all-detectors.ts);
 * `flare-redact/lite` uses this list alone.
 */
export const CORE_DETECTORS: Detector[] = [
  {
    id: 'private_key',
    label: 'Private key',
    why: 'A PEM private key is a full cryptographic identity — whoever holds it is you.',
    // Fails closed from the BEGIN line: the key ends at the first END footer of
    // any label, or at the end of the input when a truncated key has none.
    // The spaces may be percent-encoded (`%20`) or form-encoded (`+`), as when
    // a key is passed in a URL query string.
    pattern: /-----BEGIN(?: |%20|\+)(?:[A-Z0-9]+(?: |%20|\+)){0,3}PRIVATE(?: |%20|\+)KEY(?:(?: |%20|\+)BLOCK)?-----(?:[\s\S]*?-----END(?: |%20|\+)[A-Z0-9 %+]{1,72}-----|[\s\S]*)/g,
    mask: () => '[REDACTED PRIVATE KEY]',
    default: true,
  },
  {
    id: 'aws_access_key',
    label: 'AWS access key ID',
    why: 'Pairs with a secret key to control cloud resources and billing.',
    pattern: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)(?:[ \t-]?[A-Z0-9]){16}\b/g,
    validate: (value) => /^(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[A-Z0-9]{16}$/.test(value.replace(/[ \t-]/g, '')),
    mask: keepPrefix(4),
    default: true,
  },
  {
    id: 'aws_secret_key',
    label: 'AWS secret access key',
    why: 'The signing half of an AWS credential pair — full API access.',
    pattern: /(?:aws)?_?secret_?(?:access_?)?key["'\s]*[:=]\s*["']?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/gi,
    capture: 1,
    mask: () => '***',
    default: true,
    priority: 1,
    prefilter: ['secret'],
  },
  {
    id: 'github_token',
    label: 'GitHub token',
    why: 'Grants access to repositories and account actions.',
    pattern: /\b(?:gh[posur]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b/g,
    mask: keepPrefix(4),
    default: true,
  },
  {
    id: 'gitlab_token',
    label: 'GitLab token',
    why: 'GitLab access, deploy, runner and pipeline tokens grant API, repository and CI access.',
    // Routable tokens (GitLab 17+) are tried first. The portable engines check the
    // boundary after matching and keep the first alternative that matched, and the
    // legacy 20-character form matches the start of every routable token.
    pattern:
      /\b(?:gl(?:pat|rt)-[A-Za-z0-9_-]{27,300}\.[0-9a-z]{9}|glpat-[A-Za-z0-9_-]{20}|gl(?:dt|rt|ft|soat|ffct)-[A-Za-z0-9_-]{20}|glimt-[A-Za-z0-9_-]{25}|glagent-[A-Za-z0-9_-]{50}|gloas-[A-Za-z0-9_-]{64}|glptt-[a-f0-9]{40}|glcbt-[A-Za-z0-9]{1,5}_[A-Za-z0-9_-]{20})(?![A-Za-z0-9_-])/g,
    mask: (v) => v.slice(0, v.indexOf('-') + 1) + '***',
    default: true,
  },
  {
    id: 'slack_token',
    label: 'Slack token',
    why: 'Lets the holder read and post as your workspace app.',
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,64}\b/g,
    mask: keepPrefix(5),
    default: true,
  },
  {
    id: 'stripe_key',
    label: 'Stripe secret key',
    why: 'A live secret or restricted key can move real money.',
    pattern: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,64}\b/g,
    mask: (v) => v.slice(0, v.indexOf('_', v.indexOf('_') + 1) + 1) + '***',
    default: true,
  },
  {
    id: 'anthropic_key',
    label: 'Anthropic API key',
    why: 'Bills against your Anthropic account and reaches your models and data.',
    pattern: /\bsk-ant-[A-Za-z0-9_-]{24,160}\b/g,
    mask: keepPrefix(7),
    default: true,
  },
  {
    id: 'openai_key',
    label: 'OpenAI API key',
    why: 'Bills against your account and reaches your models and data.',
    pattern: /\bsk-(?!ant-|or-|lf-)(?:proj-)?[A-Za-z0-9_-]{20,256}\b/g,
    mask: keepPrefix(3),
    default: true,
  },
  {
    id: 'google_api_key',
    label: 'Google API key',
    why: 'Grants access to enabled Google Cloud APIs on your project.',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    mask: keepPrefix(4),
    default: true,
  },
  {
    id: 'sendgrid_key',
    label: 'SendGrid API key',
    why: 'Can send mail as your domain and read templates.',
    pattern: /\bSG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{16,64}\b/g,
    mask: keepPrefix(3),
    default: true,
  },
  {
    id: 'twilio_key',
    label: 'Twilio SID / key',
    why: 'Can send messages and place calls billed to your account.',
    pattern: /\b(?:AC|SK)[a-f0-9]{32}\b/g,
    mask: keepPrefix(4),
    default: true,
  },
  {
    id: 'npm_token',
    label: 'npm token',
    why: 'Can publish packages to your npm account.',
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
    mask: keepPrefix(4),
    default: true,
  },
  {
    id: 'jwt',
    label: 'JSON Web Token',
    why: 'Often a live session or bearer credential — decode it and you may be signed in.',
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g,
    mask: () => '[REDACTED JWT]',
    default: true,
  },
  {
    id: 'bearer_token',
    label: 'Bearer token',
    why: 'A bearer token in an Authorization header is a live credential.',
    pattern: /\bBearer\s+[A-Za-z0-9._~+/-]{8,}={0,2}/g,
    // Prose about the scheme ("Bearer authentication is used") is not a token.
    reject: [/^Bearer\s+(?:[Aa]uthentication|[Aa]uthorization|[Cc]redentials?|AUTHENTICATION|AUTHORIZATION|CREDENTIALS?)$/],
    mask: () => 'Bearer ***',
    default: true,
  },
  {
    id: 'basic_auth',
    label: 'Basic auth header',
    why: 'Base64 in a Basic header decodes straight back to user:password.',
    pattern: /\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}/g,
    // Base64 of user:password mixes cases or digits; a plain word such as
    // "credentials", "Authentication" or "SETTINGS" is prose.
    reject: [/^Basic\s+(?:[A-Za-z][a-z]+|[A-Z]+)$/],
    mask: () => 'Basic ***',
    default: true,
  },
  {
    id: 'authorization_scheme',
    label: 'Authorization header',
    why: 'An API key or token after an Authorization scheme such as ApiKey or Token is a live credential.',
    // Bearer and Basic have their own detectors; these are the other schemes
    // APIs use for a static key (Django REST, Okta SSWS, Azure SharedKey, ...).
    pattern: /\b(?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?(?:api[-_]?key|key|token|ssws|sharedkey|splunk|genie[-_]?key)[ \t]+[A-Za-z0-9._~+/:-]{6,}={0,2}/gi,
    mask: (m) => m.replace(AUTH_SCHEME_MASK, '$1***'),
    keep: contextKeeper(AUTH_SCHEME_MASK),
    default: true,
    risk: 'critical',
    confidence: 0.92,
  },
  {
    id: 'url_credentials',
    label: 'Credentials in URL',
    why: 'A password baked into a connection string, with or without a username, leaks the password.',
    // Also percent-encoded, as a connection string passed in a URL query:
    // `postgres%3A%2F%2Fapp%3Apw%40db`. The encoded user part stops at `%3A`,
    // the password at `%40` or `%2F`, so the mask keeps the URL valid.
    pattern: /\b[a-zA-Z][a-zA-Z0-9_+.-]{0,63}(?::\/\/[^:@\s/]*:[^@\s/]+@|%3[Aa]%2[Ff]%2[Ff](?:[^%\s&#/@:]|%(?:[015-9A-Fa-f][0-9A-Fa-f]|2[0-9A-Ea-e]|3[0-9B-Fb-f]|4[1-9A-Fa-f]))*%3[Aa](?:[^%\s&#/@]|%(?:[0135-9A-Fa-f][0-9A-Fa-f]|2[0-9A-Ea-e]|4[1-9A-Fa-f]))+%40)/g,
    mask: (m) => m.replace(URL_CREDENTIALS_MASK, '$1***$2'),
    keep: contextKeeper(URL_CREDENTIALS_MASK),
    prefilter: ['://', '%3a%2f%2f'],
    default: true,
  },
  {
    id: 'cookie_header',
    label: 'Cookie header',
    why: 'A Cookie or Set-Cookie value carries the session id, which signs the holder straight in.',
    // The header to the end of its line, or its quoted value in JSON and dicts.
    // It must hold a name=value pair, so prose like "cookie: chocolate" is left.
    pattern: /\b(?:set-)?cookie["']?[ \t]*:[ \t]*(?:"[^"\r\n]*=[^"\r\n]*"|'[^'\r\n]*=[^'\r\n]*'|[^\r\n"']*=[^\r\n"']*)/gi,
    mask: (m) => m.replace(COOKIE_MASK, '$1***$2'),
    keep: contextKeeper(COOKIE_MASK),
    default: true,
    risk: 'critical',
    // Masked whole, so it must win over the assignments and tokens inside it
    // (`csrftoken=…; sessionid=…`), however many of them there are.
    priority: 1_000_000_000,
    confidence: 0.95,
  },
  {
    id: 'generic_assignment',
    label: 'Assigned secret',
    why: 'A value assigned to a sensitive-looking field name (password=…, 密码: …) in any language.',
    pattern: assignmentPattern(),
    // Everything after the operator and an opening quote, up to a closing quote:
    // a quoted passphrase is masked whole, spaces and all.
    // A page cursor is not a credential, the same as for a field of that name:
    // `"nextPageToken":"abc"`. Its value is scanned for what it may hold itself.
    // A literal null, boolean or undefined is no secret: `password: null`, nor is
    // it one with the closing brackets of the JSON around it: `{"token":null}`.
    reject: [
      NON_SECRET_TOKEN_ASSIGNMENT_RE,
      /^[\s\S]*?(?:"\s*:\s*\[*|[:=]\s*)(?:\\"|["'])?(?:null|nil|none|true|false|undefined)(?:\\"|["'])?[}\]]*$/iu,
      // Empty JSON under the name: `{"tokens":0,"token":[{}]}`.
      /^[\s\S]*?"\s*:\s*[[\]{}]+\\?"?$/u,
    ],
    mask: (m) => m.replace(ASSIGNMENT_MASK, '$1***$2'),
    keep: contextKeeper(ASSIGNMENT_MASK),
    default: true,
    tags: ['secret'],
  },
  {
    id: 'email',
    label: 'Email address',
    why: 'Personal data that usually does not belong in logs.',
    // `%40` too, the form an address takes in a URL query (`?email=bob%40x.io`);
    // the mask keeps whichever form it found, so the URL stays valid.
    // The parts are capped at their RFC 5321 lengths: unbounded, a long run of
    // address characters made every start position rescan to the end.
    pattern: /\b[A-Za-z0-9._%+-]{1,64}(?:@|%40)[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b/g,
    mask: (m) => m.replace(/^([\s\S])[^@]*(@|%40)[\s\S]*$/, '$1***$2***'),
    default: true,
    tags: ['pii'],
    prefilter: ['@', '%40'],
  },
  {
    id: 'obfuscated_email',
    label: 'Obfuscated email address',
    why: 'An email written with explicit “at” and “dot” separators to evade ordinary filters.',
    pattern: /\b[A-Za-z0-9._%+-]{1,64}\s*(?:\[at\]|\(at\))\s*[A-Za-z0-9-]{1,63}(?:\s*(?:\[dot\]|\(dot\))\s*[A-Za-z0-9-]{1,63}){1,4}\b/gi,
    mask: (m) => (m[0] ?? '') + '*** [at] *** [dot] ***',
    default: true,
    tags: ['pii', 'email', 'obfuscated'],
    risk: 'high',
    confidence: 0.84,
    priority: 45,
    prefilter: ['[at]', '(at)'],
  },
  {
    id: 'credit_card',
    label: 'Payment card number',
    why: 'A card number in logs is a PCI-DSS violation.',
    pattern: /\b\d(?:[ -]?\d){12,18}\b/g,
    validate: luhn,
    mask: keepLast(4),
    default: true,
    tags: ['pii', 'finance'],
  },
  {
    id: 'phone',
    label: 'Phone number',
    why: 'A phone number is personal data.',
    pattern: new RegExp(PHONE, 'g'),
    validate: phoneValid,
    mask: (m) => (m.startsWith('+') ? m.slice(0, 3) : m.slice(0, 2)) + '***',
    default: false,
    tags: ['pii'],
    confidence: 0.8,
    context: {
      positive: /\b(?:phone|tel|mobile|cell|call|fax|whatsapp|viber|telefon|номер|téléphone|handy)\b/i,
      negative: /\b(?:date|version|invoice|order|ref)\b/i,
    },
  },
  {
    id: 'ipv4',
    label: 'IPv4 address',
    why: 'Can be personal data or reveal internal infrastructure.',
    pattern: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
    mask: () => '***.***.***.***',
    default: false,
    tags: ['network'],
  },
  {
    id: 'ipv6',
    label: 'IPv6 address',
    why: 'Can be personal data or reveal internal infrastructure.',
    // The full form has eight groups; every shorter form needs "::". Each "::"
    // alternative tries the longest tail first, so a compressed address is
    // masked whole, and clock times such as 12:30:45 never match. A match made
    // only of letters (dead::beef, C++ scopes) is rejected.
    pattern:
      /::(?:ffff(?::0{1,4})?:)?(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])|(?:[A-Fa-f0-9]{1,4}:){1,4}:(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])|(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}|[A-Fa-f0-9]{1,4}:(?::[A-Fa-f0-9]{1,4}){1,6}|(?:[A-Fa-f0-9]{1,4}:){1,2}(?::[A-Fa-f0-9]{1,4}){1,5}|(?:[A-Fa-f0-9]{1,4}:){1,3}(?::[A-Fa-f0-9]{1,4}){1,4}|(?:[A-Fa-f0-9]{1,4}:){1,4}(?::[A-Fa-f0-9]{1,4}){1,3}|(?:[A-Fa-f0-9]{1,4}:){1,5}(?::[A-Fa-f0-9]{1,4}){1,2}|(?:[A-Fa-f0-9]{1,4}:){1,6}:[A-Fa-f0-9]{1,4}|(?:[A-Fa-f0-9]{1,4}:){1,7}:|:(?::[A-Fa-f0-9]{1,4}){1,7}/g,
    boundary: { before: WORD_CHARS, after: WORD_CHARS },
    reject: [/^[A-Fa-f:]+$/],
    mask: () => '[REDACTED IPv6]',
    default: false,
    tags: ['network'],
  },
  {
    id: 'mac_address',
    label: 'MAC address',
    why: 'A hardware address that can identify a device.',
    pattern: /\b(?:[A-Fa-f0-9]{2}:){5}[A-Fa-f0-9]{2}\b/g,
    mask: () => '**:**:**:**:**:**',
    default: false,
    tags: ['network'],
  },
  {
    id: 'high_entropy',
    label: 'High-entropy string',
    why: 'A long random-looking token — likely a key even if its format is unknown.',
    pattern: /\b[A-Za-z0-9+/=_-]{20,80}\b/g,
    validate: (v) => entropy(v) >= 3.5,
    mask: keepPrefix(4),
    default: false,
    tags: ['secret'],
    refine: true,
  },
  {
    id: 'person_name',
    label: 'Person name',
    why: 'A person name appearing after an explicit identity label.',
    // Name tokens are joined by spaces or tabs only: "Fatima Haddad\nAddress" is a name and the next field.
    pattern: /(?:full[ _-]?name|customer[ _-]?name|contact[ _-]?name|name|ad[ıi]|isim|nombre|nom|nome|姓名|الاسم)\s*(?:[:=]|\bis\b)\s*["']?([\p{L}][\p{L}'’.-]{1,39}(?:[ \t]+[\p{L}][\p{L}'’.-]{1,39}){1,3})/giu,
    capture: 1,
    mask: (m) => m.replace(PERSON_MASK, '$1[REDACTED PERSON]$2'),
    keep: contextKeeper(PERSON_MASK),
    default: false,
    tags: ['pii', 'contextual'],
    risk: 'high',
    confidence: 0.86,
    priority: 60,
  },
  {
    id: 'street_address',
    label: 'Street address',
    why: 'A street address appearing after an explicit address label.',
    pattern: /(?:street[ _-]?address|postal[ _-]?address|shipping[ _-]?address|address|ünvan|adres|dirección|adresse|indirizzo|地址|العنوان)\s*[:=]\s*["']?(\d{1,6}\s+[\p{L}0-9.'’ -]{2,60}\s+(?:street|st|road|rd|avenue|ave|boulevard|blvd|lane|ln|drive|dr|way|küçəsi|küçe|sokak|cadde))/giu,
    capture: 1,
    mask: () => '[REDACTED ADDRESS]',
    default: false,
    tags: ['pii', 'contextual'],
    risk: 'high',
    confidence: 0.9,
    priority: 65,
  },
  {
    id: 'date_of_birth',
    label: 'Date of birth',
    why: 'A birth date is a strong quasi-identifier when linked to a person.',
    pattern: /(?:date[ _-]?of[ _-]?birth|birth[ _-]?date|dob|doğum[ _-]?tarixi|fecha[ _-]?de[ _-]?nacimiento|date[ _-]?de[ _-]?naissance|出生日期)\s*[:=]\s*["']?((?:19|20)\d{2}[-/.](?:0?[1-9]|1[0-2])[-/.](?:[12]\d|3[01]|0?[1-9])|(?:[12]\d|3[01]|0?[1-9])[-/.](?:0?[1-9]|1[0-2])[-/.](?:19|20)\d{2})/giu,
    capture: 1,
    mask: () => '[REDACTED DOB]',
    default: false,
    tags: ['pii', 'contextual'],
    risk: 'high',
    confidence: 0.96,
    priority: 70,
  },
  ...LOCALE_DETECTORS,
  ...EXTRA_DETECTORS,
];
