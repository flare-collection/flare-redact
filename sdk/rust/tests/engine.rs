//! Behaviour the conformance corpus does not pin down, plus known-answer tests
//! for the hand-written HMAC-SHA256.

use flare_redact::crypto::{hmac_sha256, sha256};
use flare_redact::{load_pack, Error, Mode, Options, PlaceholderStyle, Policy, Term, Vault};
use serde_json::json;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn sha256_matches_fips_180_4_examples() {
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn hmac_sha256_matches_rfc_4231_vectors() {
    // Test case 1.
    assert_eq!(
        hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    // Test case 2.
    assert_eq!(
        hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // Test case 6: a key longer than the block size is hashed first.
    assert_eq!(
        hex(&hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First"
        )),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    );
}

#[test]
fn redacts_strings() {
    let policy = Policy::compile(Options::new()).unwrap();
    assert_eq!(policy.redact_str("contact ada@example.com").unwrap(), "contact a***@***");
    assert_eq!(policy.redact_str("AKIAIOSFODNN7EXAMPLE").unwrap(), "AKIA***");
    assert_eq!(policy.redact_str("nothing here").unwrap(), "nothing here");
    assert_eq!(policy.redact_str("password=hunter2000").unwrap(), "password=***");
}

#[test]
fn redacts_structures_and_leaves_scalars_alone() {
    let policy = Policy::compile(Options::new()).unwrap();
    let safe = policy
        .redact(&json!({"password": "hunter2", "count": 7, "ok": true, "user": {"email": "ada@example.com"}}))
        .unwrap();
    assert_eq!(safe["password"], "***");
    assert_eq!(safe["count"], 7);
    assert_eq!(safe["ok"], true);
    assert_eq!(safe["user"]["email"], "a***@***");
}

#[test]
fn modes() {
    let label = Policy::compile(Options::new().mode(Mode::Label)).unwrap();
    assert_eq!(label.redact_str("ada@example.com").unwrap(), "[REDACTED:email]");

    let hashed = Policy::compile(Options::new().mode(Mode::Hash).transform_secret("k")).unwrap();
    let first = hashed.redact_str("ada@example.com").unwrap();
    assert_eq!(first, hashed.redact_str("ada@example.com").unwrap(), "hash mode is deterministic");
    assert!(first.starts_with("email_"));

    match Policy::compile(Options::new().mode(Mode::Hash)) {
        Err(Error::MissingSecret) => {}
        other => panic!("a keyed mode without a secret must fail, got {other:?}"),
    }
}

#[test]
fn surrogate_card_still_passes_luhn() {
    let policy = Policy::compile(Options::new().mode(Mode::Surrogate).transform_secret("k")).unwrap();
    let out = policy.redact_str("4111 1111 1111 1111").unwrap();
    assert_ne!(out, "4111 1111 1111 1111");
    assert!(flare_redact::checksums::luhn(&out, 13, 19), "surrogate {out:?} fails Luhn");
}

#[test]
fn selection_and_terms() {
    let only = Policy::compile(Options::new().only(["email"])).unwrap();
    assert_eq!(
        only.redact_str("ada@example.com AKIAIOSFODNN7EXAMPLE").unwrap(),
        "a***@*** AKIAIOSFODNN7EXAMPLE"
    );

    let terms = Policy::compile(Options::new().terms([Term::replaced_with("Bluebird", "[PROJECT]")])).unwrap();
    assert_eq!(
        terms.redact_str("Bluebirds follow Bluebird").unwrap(),
        "Bluebirds follow [PROJECT]",
        "a term must not match inside a longer word"
    );
}

#[test]
fn limits_fail_closed() {
    let mut options = Options::new();
    options.max_input_length = 8;
    let policy = Policy::compile(options).unwrap();
    match policy.redact_str(&"x".repeat(64)) {
        Err(Error::Limit(_)) => {}
        other => panic!("oversized input must fail closed, got {other:?}"),
    }
}

#[test]
fn input_limit_counts_utf16_units() {
    // 6 characters, 8 UTF-16 code units, 16 UTF-8 bytes: the limit is in UTF-16
    // units in every engine (SPEC §12).
    let text = "üüüü\u{1F600}\u{1F600}";
    let compile = |limit: usize| {
        let mut options = Options::new();
        options.max_input_length = limit;
        Policy::compile(options).unwrap()
    };
    assert!(compile(8).redact_str(text).is_ok(), "8 units fit a limit of 8");
    assert!(matches!(compile(7).redact_str(text), Err(Error::Limit(_))), "8 units exceed a limit of 7");
}

#[test]
fn scan_reports_locations_and_paths() {
    let policy = Policy::compile(Options::new()).unwrap();
    let findings = policy.scan(&json!({"note": "line one\nwrite to ada@example.com"})).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path.as_deref(), Some("note"));
    assert_eq!(findings[0].line, Some(2));
    assert_eq!(findings[0].column, Some(10));
    assert!(findings[0].value.is_none(), "values are omitted unless requested");
}

#[test]
fn vault_round_trip() {
    let mut vault = Vault::new(Options::new()).unwrap().style(PlaceholderStyle::Readable);
    let redacted = vault.redact_str("mail ada@example.com and ada@example.com").unwrap();
    assert_eq!(redacted, "mail [EMAIL_1] and [EMAIL_1]");
    assert_eq!(vault.restore_str(&redacted), "mail ada@example.com and ada@example.com");
    assert_eq!(vault.len(), 1);
}

fn readable_vault() -> Vault {
    Vault::new(Options::new()).unwrap().style(PlaceholderStyle::Readable)
}

fn store(vault: &mut Vault, secrets: &[&str]) {
    for secret in secrets {
        vault.redact(&json!({ "password": secret })).unwrap();
    }
}

#[test]
fn a_vault_hides_known_values() {
    let mut vault = readable_vault();
    vault.redact_str("my password: hunter2xyz").unwrap();
    assert_eq!(vault.redact_str("I set it to hunter2xyz.").unwrap(), "I set it to [GENERIC_ASSIGNMENT_1].");

    // Found later in the same input: in one text, and in a structure.
    let mut vault = readable_vault();
    let text = "is Tr0ub4dor-9 still valid? password: Tr0ub4dor-9";
    let redacted = vault.redact_str(text).unwrap();
    assert_eq!(redacted, "is [GENERIC_ASSIGNMENT_1] still valid? password: [GENERIC_ASSIGNMENT_1]");
    assert_eq!(vault.restore_str(&redacted), text);
    assert_eq!(
        readable_vault().redact(&json!({ "notes": ["use blue-horse-42"], "password": "blue-horse-42" })).unwrap(),
        json!({ "notes": ["use [SENSITIVE_KEY_1]"], "password": "[SENSITIVE_KEY_1]" })
    );
}

#[test]
fn known_values_need_free_edges() {
    let own = "[SENSITIVE_KEY_1]";
    let cases = [
        ("hunter2xyz", "xhunter2xyz hunter2xyz_ 1hunter2xyz", "xhunter2xyz hunter2xyz_ 1hunter2xyz".to_string()),
        ("hunter2xyz", "éhunter2xyz hunter2xyz로 设为hunter2xyz了", format!("é{own} {own}로 设为{own}了")),
        ("hunter2xyz", "hunter2xyz\u{301} 𝐀hunter2xyz hunter2xyz𝟙", format!("{own}\u{301} 𝐀{own} {own}𝟙")),
        ("hunter2xyz", "😀hunter2xyz😀 «hunter2xyz»", format!("😀{own}😀 «{own}»")),
        ("😀😀😀😀😀😀", "a😀😀😀😀😀😀b 😀😀😀😀😀", format!("a{own}b 😀😀😀😀😀")),
        ("пароль", "пароль", "пароль".to_string()),
        ("пароль1", "пароль1", own.to_string()),
        ("hunter2xyz", r#"{"m":"a:\nhunter2xyz\\nhunter2xyz"}"#, format!(r#"{{"m":"a:\n{own}\\nhunter2xyz"}}"#)),
        ("nhunter2xyz", r#"{"m":"a:\nhunter2xyz"}"#, r#"{"m":"a:\nhunter2xyz"}"#.to_string()),
        ("nhunter2xyz", r"DOMAIN\nhunter2xyz", format!(r"DOMAIN\{own}")),
        (
            "48291377",
            r#"{"n":48291377,"f":[0.48291377],"s":"\"48291377"}"#,
            format!(r#"{{"n":48291377,"f":[0.48291377],"s":"\"{own}"}}"#),
        ),
    ];
    for (secret, text, want) in cases {
        let mut vault = readable_vault();
        store(&mut vault, &[secret]);
        assert_eq!(vault.redact_str(text).unwrap(), want, "{secret:?}");
    }
}

#[test]
fn the_longest_known_value_wins_in_any_order() {
    let mut secrets = ["-blue-horse", "-blue-horse-4", "-blue-horse-42x", "-blue-house", "-blue-"];
    for _ in 0..secrets.len() {
        secrets.rotate_left(1);
        let mut vault = readable_vault();
        store(&mut vault, &secrets);
        let name = |secret| format!("[SENSITIVE_KEY_{}]", secrets.iter().position(|own| *own == secret).unwrap() + 1);
        // The two longer values do not end at a word boundary in the first one.
        let want = format!("{}-42 {} {}hose", name("-blue-horse"), name("-blue-horse-42x"), name("-blue-"));
        assert_eq!(vault.redact_str("-blue-horse-42 -blue-horse-42x -blue-hose").unwrap(), want, "{secrets:?}");
    }
}

#[test]
fn known_values_have_a_length_limit() {
    for ch in ["a", "é", "😀"] {
        let (longest, too_long) = (ch.repeat(8191) + "1", ch.repeat(8192) + "2");
        let mut vault = readable_vault();
        store(&mut vault, &[&longest, &too_long]);
        assert!(vault.redact_str(&format!("- {longest} -")).unwrap() == "- [SENSITIVE_KEY_1] -", "8192 of {ch}");
        let text = format!("- {too_long} -");
        assert!(vault.redact_str(&text).unwrap() == text, "8193 of {ch}");
    }
}

#[test]
fn a_vault_leaves_its_placeholders_alone() {
    let mut vault = readable_vault();
    let text = "my password: hunter2xyz";
    let once = vault.redact_str(text).unwrap();
    assert_eq!(vault.redact_str(&once).unwrap(), once);
    let twice = vault.redact(&json!({ "password": "[GENERIC_ASSIGNMENT_1]" })).unwrap();
    assert_eq!(vault.restore(&twice), json!({ "password": "hunter2xyz" }));
    assert_eq!(vault.restore_str(&once), text);
    assert_eq!(vault.len(), 1);
}

/// A placeholder inside a captured value stays, also when it was minted earlier in
/// the same input, and only the text around it is stored.
#[test]
fn placeholders_inside_a_new_value_stay() {
    let mut vault = readable_vault();
    let out = vault.redact_str("password: hunter2xyz\npassword: [GENERIC_ASSIGNMENT_1]-x9").unwrap();
    assert_eq!(out, "password: [GENERIC_ASSIGNMENT_1]\npassword: [GENERIC_ASSIGNMENT_1][GENERIC_ASSIGNMENT_2]");
    assert_eq!(vault.restore_str(&out), "password: hunter2xyz\npassword: hunter2xyz-x9");

    // The value is split before its parts are stored: the second part reads like
    // the placeholder that the first one gets.
    let mut vault = readable_vault();
    store(&mut vault, &["hunter2xyz"]);
    let out = vault
        .redact(&json!({ "password": "é[SENSITIVE_KEY_1]y[SENSITIVE_KEY_2]z[SENSITIVE_KEY_1]" }))
        .unwrap();
    assert_eq!(out["password"], "[SENSITIVE_KEY_2][SENSITIVE_KEY_1][SENSITIVE_KEY_3][SENSITIVE_KEY_1]");
    assert_eq!(vault.restore(&out)["password"], "éhunter2xyzy[SENSITIVE_KEY_2]zhunter2xyz");
}

#[test]
fn fixed_words_stay() {
    let mut vault = readable_vault();
    store(&mut vault, &["assistant"]);
    let input = json!([
        { "role": "assistant", "Role": "assistant", "type": ["assistant"], "status": "an assistant" },
        { "tool_choice": "assistant", "truncation": "assistant", "name": "assistant" },
    ]);
    let own = "[SENSITIVE_KEY_1]";
    let want = json!([
        { "role": "assistant", "Role": own, "type": [own], "status": format!("an {own}") },
        { "tool_choice": "assistant", "truncation": "assistant", "name": own },
    ]);
    assert_eq!(vault.redact(&input).unwrap(), want);
}

#[test]
fn many_known_values_stay_fast() {
    let mut vault = readable_vault();
    for i in 0..5000 {
        store(&mut vault, &[&format!("customer-{i:06}")]);
    }
    let line = "customer-004999 met customer-x99999 ";
    let lines = (1 << 20) / line.len();
    let start = std::time::Instant::now();
    let out = vault.redact_str(&line.repeat(lines)).unwrap();
    let elapsed = start.elapsed();
    assert!(out == "[SENSITIVE_KEY_5000] met customer-x99999 ".repeat(lines));
    println!("5,000 values over 1 MB: {elapsed:?}");
    assert!(elapsed.as_secs() < 30, "5,000 values over 1 MB took {elapsed:?}");
}

/// From the moment the placeholder is minted, the text is the placeholder.
#[test]
fn an_original_can_read_like_a_later_placeholder() {
    let mut vault = readable_vault();
    store(&mut vault, &["[SENSITIVE_KEY_2]"]);
    assert_eq!(vault.redact_str("see [SENSITIVE_KEY_2] now").unwrap(), "see [SENSITIVE_KEY_1] now");
    store(&mut vault, &["other-value"]);
    assert_eq!(vault.redact_str("see [SENSITIVE_KEY_2] now").unwrap(), "see [SENSITIVE_KEY_2] now");
}

/// Each value is a start of the next, and none of them may be cut out of the text.
#[test]
fn nested_known_values_stay_fast() {
    let mut vault = Vault::new(Options::new().only(["email"])).unwrap();
    for i in 0..1000 {
        store(&mut vault, &["1".repeat(7 + i).as_str()]);
    }
    let text = "1".repeat(1 << 18);
    let start = std::time::Instant::now();
    assert!(vault.redact_str(&text).unwrap() == text);
    let elapsed = start.elapsed();
    println!("1,000 nested values over 256 KB: {elapsed:?}");
    assert!(elapsed.as_secs() < 30, "1,000 nested values over 256 KB took {elapsed:?}");
}

/// Every value of the second call is a start of all those of the first.
#[test]
fn storing_nested_values_stays_fast() {
    let mut vault = readable_vault();
    let start = std::time::Instant::now();
    for shortest in [1004, 4] {
        let secrets: Vec<String> = (shortest..shortest + 1000).map(|count| "a!".repeat(count)).collect();
        vault.redact(&json!({ "password": secrets })).unwrap();
    }
    let elapsed = start.elapsed();
    println!("two calls with 1,000 nested values: {elapsed:?}");
    assert!(elapsed.as_secs() < 30, "two calls with 1,000 nested values took {elapsed:?}");
    assert_eq!(vault.redact_str(&"a!".repeat(1500)).unwrap(), "[SENSITIVE_KEY_497]");
}

#[test]
fn stream_restores_across_chunks() {
    let mut vault = Vault::new(Options::new()).unwrap().style(PlaceholderStyle::Readable);
    vault.redact_str("ada@example.com").unwrap();
    let mut restorer = vault.stream();
    let mut out = restorer.push("reply to [EMA");
    out.push_str(&restorer.push("IL_1] soon"));
    out.push_str(&restorer.flush());
    assert_eq!(out, "reply to ada@example.com soon");
}

#[test]
fn opaque_placeholders_do_not_repeat() {
    let mut first = Vault::new(Options::new()).unwrap();
    let mut second = Vault::new(Options::new()).unwrap();
    let a = first.redact_str("ada@example.com").unwrap();
    let b = second.redact_str("ada@example.com").unwrap();
    assert_ne!(a, b);
    assert!(a.starts_with("[FR_EMAIL_"));
}

#[test]
fn packs_reject_non_portable_patterns() {
    let template = |pattern: &str| {
        format!(
            r#"{{"spec":"FRS-1","id":"t","version":"1","detectors":[{{"id":"a","label":"A","why":"w.","pattern":{},"mask":{{"type":"fixed","text":"*"}},"default":true,"risk":"low","confidence":0.5}}]}}"#,
            serde_json::to_string(pattern).unwrap()
        )
    };
    for pattern in [r"TICKET-(?!0)[0-9]{4}", r"\bTICKET-[0-9]{4}", r"TICKET-\d+", r"^TICKET-[0-9]{4}", "[0-9]*"] {
        assert!(load_pack(&template(pattern)).is_err(), "pattern {pattern:?} should not load");
    }
    assert!(load_pack(r#"{"spec":"FRS-2","id":"t","version":"1","detectors":[]}"#).is_err());
}

#[test]
fn pack_dot_excludes_the_javascript_line_terminators() {
    // The regex crate's `.` excludes only \n; the spec's `.` is JavaScript's.
    let template = |pattern: &str| {
        format!(
            r#"{{"spec":"FRS-1","id":"t","version":"1","detectors":[{{"id":"a","label":"A","why":"w.","pattern":{},"mask":{{"type":"fixed","text":"[T]"}},"default":true,"risk":"low","confidence":0.5}}]}}"#,
            serde_json::to_string(pattern).unwrap()
        )
    };
    let cases = [
        ("k.y[0-9]+", "k\ry1 k\u{2028}y2 k\u{2029}y3 k\ny4 k\u{85}y5 k.y6 k[y7", "k\ry1 k\u{2028}y2 k\u{2029}y3 k\ny4 [T] [T] [T]"),
        ("k[.]y[0-9]", "k.y1 kxy2", "[T] kxy2"),
        (r"k\.y[0-9]", "k.y1 kxy2", "[T] kxy2"),
    ];
    for (pattern, input, want) in cases {
        let pack = std::sync::Arc::new(load_pack(&template(pattern)).unwrap());
        let policy = Policy::compile(Options::new().pack(pack)).unwrap();
        assert_eq!(policy.redact_str(input).unwrap(), want, "pattern {pattern:?}");
    }
}

#[test]
fn packs_reject_unknown_validators() {
    let document = r#"{"spec":"FRS-1","id":"t","version":"1","detectors":[
        {"id":"a","label":"A","why":"w.","pattern":"TICKET-[0-9]{4}",
         "validators":[{"name":"not_a_real_checksum"}],
         "mask":{"type":"fixed","text":"*"},"default":true,"risk":"low","confidence":0.5}]}"#;
    assert!(load_pack(document).is_err());
}
