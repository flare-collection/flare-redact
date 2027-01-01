import { expandDottedI, normalizeKeyName } from './fold.js';

/**
 * Words that name a secret, across languages. Used to catch `password=…` style
 * assignments and sensitive object keys in non-English codebases. Most entries
 * are identifier-shaped; a phrase that languages write with spaces (`mot de
 * passe`, `mật khẩu`, `كلمة المرور`) is listed with single spaces, and in free
 * text each space matches any run of spaces and tabs. Structured secrets (API keys, JWTs, cards) are language-independent
 * and handled by their own detectors — this list is only for the word-based ones.
 */
export const SECRET_KEYWORDS: string[] = Array.from(
  new Set(
    [
      // 1. English
      'password', 'passwd', 'pwd', 'secret', 'token', 'apikey', 'api_key', 'api-key',
      'access_key', 'access-key', 'accesskey', 'secret_key', 'client_secret',
      'private_key', 'privatekey', 'credential', 'credentials', 'auth_token', 'passphrase',
      'api key', 'access key', 'secret key', 'private key',
      'session_id', 'sessionid', 'session-id', 'jsessionid', 'phpsessid',
      // 2. Chinese
      '密码', '密碼', '秘密', '令牌', '密钥', '私钥', '口令',
      // 3. Hindi
      'पासवर्ड', 'गुप्त', 'कुंजी', 'टोकन',
      // 4. Spanish
      'contraseña', 'contrasena', 'clave', 'secreto', 'credencial',
      'clave secreta', 'clave de acceso', 'clave api',
      // 5. Arabic
      'كلمةالمرور', 'كلمةالسر', 'سر', 'رمز', 'مفتاح', 'سري',
      'كلمة المرور', 'كلمة السر', 'كلمة مرور', 'رمز المرور',
      // 6. French
      'motdepasse', 'mot_de_passe', 'motdepass', 'clé', 'clef', 'clésecrète', 'secret',
      'mot de passe', 'clé secrète', 'clé api',
      // 7. Portuguese
      'senha', 'segredo', 'chavesecreta', 'chave',
      'chave secreta', 'chave de acesso', 'chave de api', 'chave api',
      // 8. Russian
      'пароль', 'секрет', 'токен', 'ключ', 'секретныйключ',
      'секретный ключ', 'ключ доступа', 'ключ api',
      // 9. Japanese
      'パスワード', '秘密', 'トークン', '暗証番号', '合言葉',
      // 10. German
      'passwort', 'kennwort', 'geheimnis', 'geheim', 'schlüssel', 'schluessel', 'zugangsschlüssel',
      // 11. Korean
      '비밀번호', '암호', '비밀', '토큰', '비밀키',
      '비밀 번호', '비밀 키', 'api 키',
      // 12. Turkish
      'şifre', 'sifre', 'parola', 'gizli', 'anahtar', 'gizlianahtar',
      'gizli anahtar', 'api anahtarı', 'erişim anahtarı',
      // 13. Italian
      'segreto', 'chiave', 'parolachiave', 'parola_chiave', 'credenziale',
      'parola chiave', 'chiave segreta', 'chiave api',
      // 14. Persian
      'رمز', 'رمزعبور', 'گذرواژه', 'کلمهعبور', 'کلید', 'محرمانه',
      'رمز عبور', 'کلمه عبور', 'کلید مخفی', 'کلید خصوصی',
      // 15. Polish
      'hasło', 'haslo', 'tajne', 'klucz', 'poufne',
      'klucz api', 'klucz tajny', 'tajny klucz',
      // 16. Ukrainian
      'пароль', 'секрет', 'ключ', 'таємний',
      'таємний ключ', 'ключ доступу',
      // 17. Dutch
      'wachtwoord', 'geheim', 'sleutel',
      'geheime sleutel',
      // 18. Vietnamese
      'matkhau', 'mat_khau', 'bimat', 'khoa',
      'mật khẩu', 'mat khau', 'mật_khẩu', 'bí mật', 'khóa bí mật', 'khóa api',
      // 19. Indonesian
      'katasandi', 'kata_sandi', 'sandi', 'rahasia', 'kunci',
      'kata sandi', 'kunci api', 'kunci rahasia',
      // 20. Thai
      'รหัสผ่าน', 'ความลับ',
      // 21. Greek
      'κωδικός', 'μυστικό', 'κλειδί',
      'κωδικός πρόσβασης', 'μυστικό κλειδί', 'κλειδί api',
      // 22. Hebrew
      'סיסמה', 'סוד', 'מפתח',
      'סיסמא', 'מפתח סודי', 'מפתח api',
      // 23. Azerbaijani
      'şifrə', 'parol', 'gizli', 'açar', 'məxfi',
      'gizli açar', 'api açarı',
      // 24. Romanian
      'parolă', 'parola', 'cheie',
      'cheie secretă', 'cheie api', 'cheia api',
    ].map((w) => w.toLowerCase()),
  ),
);

/**
 * Names that end in KEY and hold a credential: `DD_APP_KEY`, `license_key`,
 * `SUPABASE_SERVICE_ROLE_KEY`, Rails' `SECRET_KEY_BASE`. Shared by the field rule
 * and by assignments in text. Text takes them only as identifiers, without a
 * space: `Service keys: stored in the vault` is a sentence.
 *
 * Left out on purpose, because they name data and not a secret: `primary_key`,
 * `sort_key`, `partition_key`, `cache_key`, `foreign_key`, `idempotency_key`,
 * `public_key`, `storage_key` (a path in a bucket) and `routing_key` (a message
 * queue topic). Azure's storage key and PagerDuty's routing key count only with
 * the vendor in the name.
 */
const CREDENTIAL_KEY_NAMES =
  '(?:api|app|application|access|secret|private|encryption|decryption|signing|master|client|consumer|account|service|service[_. -]?role|admin|auth' +
  '|session|cookie|server|license|licence|webhook|deploy|integration|subscription|shared|hmac|jwt' +
  '|azure[_. -]?storage|pagerduty[_. -]?routing)[_. -]?keys?|secret[_. -]?key[_. -]?base';

const CREDENTIAL_KEY_IDENTIFIERS = CREDENTIAL_KEY_NAMES.replaceAll('[_. -]', '[_.-]');

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Alternation of all keywords, longest first so `api_key` wins over any prefix.
 * A space in a phrase matches any run of spaces and tabs.
 */
function keywordAlternation(): string {
  return [...SECRET_KEYWORDS]
    .sort((a, b) => b.length - a.length)
    .map((word) => escapeRe(word).replace(/ /g, '[ \\t]+'))
    .join('|');
}

/**
 * The value of an assignment: a quoted string of any length up to its closing
 * quote, spaces, commas and escaped quotes included, so `password = "correct
 * horse battery staple"` and `password: "abc"` are masked whole; or an unquoted run
 * of at least four characters up to whitespace, a quote, `,`, `;` or `&`, so
 * `?session_id=…&page=2` keeps `&page=2`. An unquoted run of one to three
 * characters before an `&` is a value with an `&` in it and runs on past it.
 */
const ASSIGNED_VALUE =
  // \"...\" is a quoted value inside JSON text (`{"cmd":"password=\"x\""}`).
  `(?:\\\\"(?:[^"\\\\\\r\\n]|\\\\[^"\\r\\n])+\\\\"` +
  `|"(?:[^"\\\\\\r\\n]|\\\\[^\\r\\n])+"` +
  `|'(?:[^'\\\\\\r\\n]|\\\\[^\\r\\n])+'` +
  `|["']?(?:[^\\s"',;&]{4,}|[^\\s"',;&]{1,3}&[^\\s"',;]*)["']?)`;

/** Words before `token` that make it a pagination cursor or a count (SPEC §9). */
const CURSOR_WORDS = '(?:next|page|continuation|pagination|cursor|sync|resume|max)';
const ASSIGNS = `["'\\\\\\s]*[:=]`;
const CURSOR_ASSIGNMENT = `${CURSOR_WORDS}[_.-]?token${ASSIGNS}`;

/** `PAGE_TOKEN=EAAB...` is the access token of a Facebook page, not a cursor. */
const FACEBOOK_PAGE_TOKEN = `page[_.-]?token${ASSIGNS}\\s*(?:\\\\"|["'])?EAA[A-Za-z0-9]{20,}(?:\\\\"|["'])?`;

/**
 * `next_token=`, `"nextPageToken":`. assignmentPattern() tries these names before
 * the keywords and matches only the name, so its detector can reject them and go
 * on with the value.
 */
export const NON_SECRET_TOKEN_ASSIGNMENT_RE = new RegExp(`^${expandDottedI(CURSOR_ASSIGNMENT)}$`, 'iu');

/** `password = value` / `密码: value` in any listed language. Unicode-aware. */
export function assignmentPattern(): RegExp {
  const source =
    `${FACEBOOK_PAGE_TOKEN}|${CURSOR_ASSIGNMENT}` +
    `|(?:${keywordAlternation()}|${CREDENTIAL_KEY_IDENTIFIERS})${ASSIGNS}\\s*${ASSIGNED_VALUE}`;
  return new RegExp(expandDottedI(source), 'giu');
}

/** Object keys that are sensitive by name, in any listed language. */
export const MULTILANG_KEY_SET: ReadonlySet<string> = new Set(SECRET_KEYWORDS);

/** The keywords in the form normalizeKeyName produces, so `ŞİFRE` and `ΚΩΔΙΚΌΣ` hit. */
const NORMALIZED_KEYWORDS: ReadonlySet<string> = new Set(SECRET_KEYWORDS.map(normalizeKeyName));

/**
 * English names a field is sensitive under, compared against the normalised key
 * (SPEC §9). Two shapes match:
 *
 * - the key ends with a credential word, glued or not: `password`, `secret`,
 *   `token`, `credentials`, `cookie`, `passphrase`, `mnemonic`, or a two-word
 *   name such as `api_key`, `private_key`, `session_id` or `card_number`, so
 *   `db_password`, `DbPassword`, `accessToken`, `apiSecret` and
 *   `aws_secret_access_key` all hit;
 * - the key is, or ends in `_`, `-`, `.` or a space followed by, a short word
 *   that is only safe as a whole word: `pass`, `auth`, `authorization`, `bearer`,
 *   `csrf`, `xsrf`, `jwt`, `pin`, `otp`, `totp`, `hotp`, `cvv`, `cvv2`, `cvc`,
 *   `ssn`, `dsn`, `creds`, `pwd`.
 *
 * Look-alikes such as `author`, `monkey`, `keyboard`, `publicKey`, `tokenizer`,
 * `max_tokens` and `secret_name` do not end in one of these and stay readable.
 * Kept here rather than next to the detectors so key matching has one home.
 */
export const SENSITIVE_KEY_RE = new RegExp(
  '^(?:' +
    '[\\s\\S]*(?:pass(?:word|wd|phrase)|secret|token|credentials?|cookies?|mnemonic' +
    `|${CREDENTIAL_KEY_NAMES}` +
    '|session[_. -]?id|credit[_. -]?card|card[_. -]?number|connection[_. -]?string' +
    '|(?:seed|recovery)[_. -]?phrase)' +
    '|(?:[\\s\\S]*[_. -])?(?:pass|auth|authorization|bearer|csrf|xsrf|jwt|pin|otp|totp|hotp|cvv2?|cvc|ssn|dsn|creds|pwd)' +
    ')$',
);

/**
 * Keys that end in `token` but name a pagination cursor or a count, not a
 * credential: `next_token`, `nextPageToken`, `continuation_token`, `max_token`.
 * A key that matches this is not sensitive by name unless it is a keyword.
 */
export const NON_SECRET_TOKEN_KEY_RE = new RegExp(`^[\\s\\S]*${CURSOR_WORDS}[_. -]?token$`);

/**
 * The answer depends on the key alone, and log records repeat the same few
 * hundred keys, so it is remembered. Bounded: past the limit the cache starts
 * over, and long keys are not kept.
 */
const KEY_NAME_CACHE_SIZE = 4096;
const KEY_NAME_CACHE_KEY_LENGTH = 128;
const keyNameCache = new Map<string, boolean>();

/**
 * Whether a key is sensitive by name (SPEC §9): its normalised form matches the
 * English rule above and is not a pagination token, or is one of the
 * multilingual keywords.
 */
export function isSensitiveKeyName(key: string): boolean {
  const known = keyNameCache.get(key);
  if (known !== undefined) return known;
  const name = normalizeKeyName(key);
  const sensitive =
    (SENSITIVE_KEY_RE.test(name) && !NON_SECRET_TOKEN_KEY_RE.test(name)) ||
    NORMALIZED_KEYWORDS.has(name);
  if (key.length <= KEY_NAME_CACHE_KEY_LENGTH) {
    if (keyNameCache.size >= KEY_NAME_CACHE_SIZE) keyNameCache.clear();
    keyNameCache.set(key, sensitive);
  }
  return sensitive;
}

