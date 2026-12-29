"""Field names that are sensitive by convention, in 24 major languages.

Structured secrets — API keys, JWTs, card numbers — carry their own shape and
are found by pattern. Word-based secrets are not: ``password``, ``密码``,
``şifrə`` and ``كلمةالمرور`` are only recognisable as *names*. This list is what
lets ``{"parola": "hunter2"}`` be redacted in an Italian codebase and
``parol: hunter2`` in an Azerbaijani log line.

Most entries are identifier-shaped; a phrase that languages write with spaces
(``mot de passe``, ``mật khẩu``, ``كلمة المرور``) is listed with single spaces.
The same list serves both roles: object key names, and the left-hand side of an
assignment.
"""

from __future__ import annotations

import re
from typing import FrozenSet, Tuple

__all__ = [
    "SECRET_KEYWORDS",
    "MULTILANG_KEY_SET",
    "SENSITIVE_KEY_PATTERN",
    "NON_SECRET_TOKEN_KEY_PATTERN",
    "normalize_key_name",
    "is_sensitive_key_name",
]

_RAW: Tuple[str, ...] = (
    # 1. English
    "password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "api-key",
    "access_key", "access-key", "accesskey", "secret_key", "client_secret",
    "private_key", "privatekey", "credential", "credentials", "auth_token", "passphrase",
    "api key", "access key", "secret key", "private key", "session_id", "sessionid", "session-id", "jsessionid", "phpsessid",
    # 2. Chinese
    "密码", "密碼", "秘密", "令牌", "密钥", "私钥", "口令",
    # 3. Hindi
    "पासवर्ड", "गुप्त", "कुंजी", "टोकन",
    # 4. Spanish
    "contraseña", "contrasena", "clave", "secreto", "credencial",
    "clave secreta", "clave de acceso", "clave api",
    # 5. Arabic
    "كلمةالمرور", "كلمةالسر", "سر", "رمز", "مفتاح", "سري",
    "كلمة المرور", "كلمة السر", "كلمة مرور", "رمز المرور",
    # 6. French
    "motdepasse", "mot_de_passe", "motdepass", "clé", "clef", "clésecrète",
    "mot de passe", "clé secrète", "clé api",
    # 7. Portuguese
    "senha", "segredo", "chavesecreta", "chave",
    "chave secreta", "chave de acesso", "chave de api", "chave api",
    # 8. Russian
    "пароль", "секрет", "токен", "ключ", "секретныйключ",
    "секретный ключ", "ключ доступа", "ключ api",
    # 9. Japanese
    "パスワード", "トークン", "暗証番号", "合言葉",
    # 10. German
    "passwort", "kennwort", "geheimnis", "geheim", "schlüssel", "schluessel", "zugangsschlüssel",
    # 11. Korean
    "비밀번호", "암호", "비밀", "토큰", "비밀키",
    "비밀 번호", "비밀 키", "api 키",
    # 12. Turkish
    "şifre", "sifre", "parola", "gizli", "anahtar", "gizlianahtar",
    "gizli anahtar", "api anahtarı", "erişim anahtarı",
    # 13. Italian
    "segreto", "chiave", "parolachiave", "parola_chiave", "credenziale",
    "parola chiave", "chiave segreta", "chiave api",
    # 14. Persian
    "رمزعبور", "گذرواژه", "کلمهعبور", "کلید", "محرمانه",
    "رمز عبور", "کلمه عبور", "کلید مخفی", "کلید خصوصی",
    # 15. Polish
    "hasło", "haslo", "tajne", "klucz", "poufne",
    "klucz api", "klucz tajny", "tajny klucz",
    # 16. Ukrainian
    "таємний",
    "таємний ключ", "ключ доступу",
    # 17. Dutch
    "wachtwoord", "sleutel",
    "geheime sleutel",
    # 18. Vietnamese
    "matkhau", "mat_khau", "bimat", "khoa",
    "mật khẩu", "mat khau", "mật_khẩu", "bí mật", "khóa bí mật", "khóa api",
    # 19. Indonesian
    "katasandi", "kata_sandi", "sandi", "rahasia", "kunci",
    "kata sandi", "kunci api", "kunci rahasia",
    # 20. Thai
    "รหัสผ่าน", "ความลับ",
    # 21. Greek
    "κωδικός", "μυστικό", "κλειδί",
    "κωδικός πρόσβασης", "μυστικό κλειδί", "κλειδί api",
    # 22. Hebrew
    "סיסמה", "סוד", "מפתח",
    "סיסמא", "מפתח סודי", "מפתח api",
    # 23. Azerbaijani
    "şifrə", "parol", "açar", "məxfi",
    "gizli açar", "api açarı",
    # 24. Romanian
    "parolă", "cheie",
    "cheie secretă", "cheie api", "cheia api",
)

#: Deduplicated, lowercased keyword list in declaration order.
SECRET_KEYWORDS: Tuple[str, ...] = tuple(dict.fromkeys(word.lower() for word in _RAW))

#: Fast membership test for object key names.
MULTILANG_KEY_SET: FrozenSet[str] = frozenset(SECRET_KEYWORDS)

#: English key names that are sensitive by convention (FRS-1 §9), matched with
#: ``fullmatch`` against the normalised key. A key is sensitive when it ends with
#: a credential word, glued or not (``db_password``, ``DbPassword``,
#: ``accessToken``, ``apiSecret``, ``aws_secret_access_key``), or when it is, or
#: ends in ``_``, ``-``, ``.`` or a space followed by, a short word that is only
#: safe whole (``pass``, ``auth``, ``pin``, ``otp``, ``cvv``, ``ssn``, ``dsn``,
#: ``pwd`` and the rest). Look-alikes such as ``author``, ``monkey``,
#: ``publicKey``, ``tokenizer`` and ``max_tokens`` stay readable.
SENSITIVE_KEY_PATTERN = (
    r"[\s\S]*(?:pass(?:word|wd|phrase)|secret|token|credentials?|cookies?|mnemonic"
    r"|(?:api|app|application|access|secret|private|encryption|decryption|signing|master|client|consumer|account|service|service[_. -]?role|admin|auth"
    r"|session|cookie|server|license|licence|webhook|deploy|integration|subscription|shared|hmac|jwt"
    r"|azure[_. -]?storage|pagerduty[_. -]?routing)[_. -]?keys?|secret[_. -]?key[_. -]?base"
    r"|session[_. -]?id|credit[_. -]?card|card[_. -]?number|connection[_. -]?string"
    r"|(?:seed|recovery)[_. -]?phrase)"
    r"|(?:[\s\S]*[_. -])?(?:pass|auth|authorization|bearer|csrf|xsrf|jwt|pin|otp|totp"
    r"|hotp|cvv2?|cvc|ssn|dsn|creds|pwd)"
)

#: Keys that end in ``token`` but name a pagination cursor or a count, not a
#: credential (``next_token``, ``nextPageToken``, ``max_token``). Such a key is
#: not sensitive by name unless it is a keyword.
NON_SECRET_TOKEN_KEY_PATTERN = (
    r"[\s\S]*(?:next|page|continuation|pagination|cursor|sync|resume|max)[_. -]?token"
)


def normalize_key_name(name: str) -> str:
    """The form a key name is compared in (FRS-1 §9).

    İ and ı become i, every character takes its simple lowercase mapping, then
    final sigma and long s fold to σ and s. ``str.lower`` differs from simple
    lowercasing only in İ and the final-sigma rule, both of which this erases, so
    ``ŞİFRE``, ``GİZLİ`` and ``ΚΩΔΙΚΌΣ`` compare equal to their keywords in every
    FRS-1 engine.
    """
    return (
        name.replace("\u0130", "i")
        .replace("\u0131", "i")
        .lower()
        .replace("\u03c2", "\u03c3")
        .replace("\u017f", "s")
    )


_NORMALIZED_KEYWORDS: FrozenSet[str] = frozenset(normalize_key_name(word) for word in SECRET_KEYWORDS)
_SENSITIVE_KEY_NAME = re.compile(SENSITIVE_KEY_PATTERN)
_NON_SECRET_TOKEN_KEY = re.compile(NON_SECRET_TOKEN_KEY_PATTERN)


def is_sensitive_key_name(name: str) -> bool:
    """Whether a key is sensitive by name: its normalised form matches the
    English rule and is not a pagination token, or is a multilingual keyword."""
    normal = normalize_key_name(name)
    if _SENSITIVE_KEY_NAME.fullmatch(normal) and not _NON_SECRET_TOKEN_KEY.fullmatch(normal):
        return True
    return normal in _NORMALIZED_KEYWORDS
