package io.github.flarecollection.redact;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.Test;

class EngineTest {
    private static final String SMILE = new String(Character.toChars(0x1F600));

    private static String repeat(String s, int n) {
        StringBuilder out = new StringBuilder(s.length() * n);
        for (int i = 0; i < n; i++) {
            out.append(s);
        }
        return out.toString();
    }

    private static Pack pack(String detector) {
        return Pack.load("{\"spec\":\"FRS-1\",\"id\":\"test\",\"version\":\"1\",\"detectors\":[" + detector + "]}");
    }

    private static String detector(String pattern) {
        return "{\"id\":\"t\",\"label\":\"T\",\"why\":\"w\",\"pattern\":" + Json.stringify(pattern)
            + ",\"mask\":{\"type\":\"fixed\"},\"default\":true,\"risk\":\"high\",\"confidence\":0.9}";
    }

    @Test
    void masksTheDefaults() {
        String out = FlareRedact.redactString("contact ada@example.com now");
        assertFalse(out.contains("ada@example.com"), out);
        assertTrue(out.startsWith("contact ") && out.endsWith(" now"), out);
        assertTrue(FlareRedact.isClean("the quick brown fox"));
        assertFalse(FlareRedact.isClean("AKIAIOSFODNN7EXAMPLE"));
    }

    @Test
    void inputLimitCountsUtf16Units() {
        String text = "üüüü" + SMILE + SMILE;
        assertEquals(8, text.length());
        Policy fits = Policy.compile(RedactOptions.builder().maxInputLength(8).build());
        assertEquals(text, fits.redactString(text));
        Policy over = Policy.compile(RedactOptions.builder().maxInputLength(7).build());
        assertThrows(RedactionLimitException.class, () -> over.redactString(text));
    }

    @Test
    void tooManyFindingsFailClosed() {
        Policy policy = Policy.compile(RedactOptions.builder().maxFindings(3).build());
        String text = repeat("ada@example.com ", 4);
        assertThrows(RedactionLimitException.class, () -> policy.redactString(text));
    }

    @Test
    void regexStackExhaustionFailsClosed() {
        Policy policy = Policy.compile(RedactOptions.builder().pack(pack(detector("(?:a|b)+x"))).build());
        String text = repeat("ab", 1_000_000);
        assertThrows(RedactionLimitException.class, () -> policy.redactString(text));
    }

    @Test
    void keyedModesNeedASecret() {
        assertThrows(FlareRedactException.class,
            () -> Policy.compile(RedactOptions.builder().mode(Mode.HASH).build()));
        Policy hash = Policy.compile(RedactOptions.builder().mode(Mode.HASH).transformSecret("k").build());
        String out = hash.redactString("mail ada@example.com");
        assertTrue(out.matches("mail email_[0-9a-f]{32}"), out);
        assertEquals(out, hash.redactString("mail ada@example.com"));
    }

    @Test
    void labelAndFixedMasks() {
        Policy label = Policy.compile(RedactOptions.builder().mode(Mode.LABEL).build());
        assertEquals("mail [REDACTED:email]", label.redactString("mail ada@example.com"));
        Policy fixed = Policy.compile(RedactOptions.builder().mask("#").build());
        assertEquals("mail #", fixed.redactString("mail ada@example.com"));
        Policy custom = Policy.compile(RedactOptions.builder()
            .maskFunction((value, d) -> "<" + d.id() + ":" + value.length() + ">").build());
        assertEquals("mail <email:15>", custom.redactString("mail ada@example.com"));
    }

    @Test
    void zeroWidthSplicesAreCovered() {
        String spliced = "key AKIA​IOSFODNN7EXAMPLE end";
        String out = FlareRedact.redactString(spliced);
        assertFalse(out.contains("IOSFODNN7"), out);
        assertTrue(out.startsWith("key ") && out.endsWith(" end"), out);
    }

    @Test
    void termsRespectUnicodeWordBoundaries() {
        Policy policy = Policy.compile(RedactOptions.builder()
            .terms(Arrays.asList(Term.of("Bluebird"), Term.of("istanbul", "[CITY]"), Term.of("café"))).build());
        assertEquals("*** and Bluebirds", policy.redactString("Bluebird and Bluebirds"));
        assertEquals("[CITY]!", policy.redactString("İSTANBUL!"));
        // A combining mark or an astral letter next to the term makes it part of a word.
        String astral = new String(Character.toChars(0x10400));
        assertEquals("bluebird́", policy.redactString("bluebird́"));
        assertEquals(astral + "bluebird", policy.redactString(astral + "bluebird"));
        assertEquals(SMILE + "***", policy.redactString(SMILE + "bluebird"));
    }

    @Test
    void termsCanBeCaseSensitive() {
        Policy policy = Policy.compile(RedactOptions.builder().terms("Atlas").termsCaseSensitive(true).build());
        assertEquals("*** atlas", policy.redactString("Atlas atlas"));
    }

    @Test
    void caseFoldingUsesTheBundledTable() {
        assertTrue(Arrays.stream(CaseFolding.orbit('k')).anyMatch(c -> c == 0x212A), "Kelvin sign");
        assertArrayEquals(new int[] {'I', 'i', 0x130, 0x131}, CaseFolding.orbit(0x131));
        assertNotNull(CaseFolding.orbit(0x1C89), "Unicode 16 additions are present on every JDK");
        assertNull(CaseFolding.orbit('1'));
        Policy policy = Policy.compile(RedactOptions.builder().pack(pack(
            "{\"id\":\"t\",\"label\":\"T\",\"why\":\"w\",\"pattern\":\"secret[0-9]\",\"flags\":\"i\","
                + "\"mask\":{\"type\":\"fixed\"},\"default\":true,\"risk\":\"high\",\"confidence\":0.9}")).build());
        assertEquals("*** ***", policy.redactString("SECRET1 ſecret2"));
    }

    @Test
    void sensitiveKeysAreNormalised() {
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("PASSWORD", "hunter2");
        input.put("Şifrə", "x1");
        input.put("Passwort", "x2");
        input.put("note", "fine");
        Map<?, ?> out = (Map<?, ?>) FlareRedact.redact(input);
        assertEquals("***", out.get("PASSWORD"));
        assertEquals("***", out.get("Şifrə"));
        assertEquals("***", out.get("Passwort"));
        assertEquals("fine", out.get("note"));

        Policy names = Policy.compile(RedactOptions.builder().keyNames("internal_id").build());
        Map<String, Object> custom = new LinkedHashMap<>();
        custom.put("INTERNAL_ID", "42");
        custom.put("password", "kept");
        Map<?, ?> redacted = (Map<?, ?>) names.redact(custom);
        assertEquals("***", redacted.get("INTERNAL_ID"));
        assertEquals("kept", redacted.get("password"));

        Policy none = Policy.compile(RedactOptions.builder().keyNames(Collections.emptyList()).build());
        assertEquals("kept", ((Map<?, ?>) none.redact(custom)).get("password"));
    }

    @Test
    void scanReportsPathsAndPositions() {
        Map<String, Object> user = new LinkedHashMap<>();
        user.put("email", "x ada@example.com");
        user.put("password", "hunter2");
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("user", user);
        input.put("items", Arrays.asList("a", "line one\nmail grace@example.org"));
        List<Finding> findings = Policy.compile(RedactOptions.builder().includeValues(true).build()).scan(input);
        assertEquals(3, findings.size());
        assertEquals("user.email", findings.get(0).path());
        assertEquals(2, findings.get(0).start());
        assertEquals("ada@example.com", findings.get(0).value());
        assertEquals("user.password", findings.get(1).path());
        assertEquals(-1, findings.get(1).start());
        assertEquals("sensitive_key", findings.get(1).detector());
        assertEquals("items[1]", findings.get(2).path());
        assertEquals(2, findings.get(2).line());
        assertEquals(6, findings.get(2).column());
        assertNull(FlareRedact.scan(input).get(0).value(), "values are left out by default");
        Summary summary = FlareRedact.summarize(input);
        assertEquals(3, summary.total());
        assertEquals(Integer.valueOf(2), summary.byDetector().get("email"));
    }

    @Test
    void structuredValuesKeepTheirShapeAndCycles() {
        Map<String, Object> node = new LinkedHashMap<>();
        List<Object> list = new ArrayList<>();
        list.add("ada@example.com");
        list.add(list);
        node.put("list", list);
        node.put("n", 42);
        node.put("arr", new String[] {"grace@example.org"});
        Map<?, ?> out = (Map<?, ?>) FlareRedact.redact(node);
        List<?> outList = (List<?>) out.get("list");
        assertFalse(String.valueOf(outList.get(0)).contains("ada@"));
        assertSame(outList, outList.get(1));
        assertEquals(42, out.get("n"));
        assertTrue(out.get("arr") instanceof String[]);
        assertEquals(1, FlareRedact.scan(list).size());
    }

    @Test
    void redactJsonRoundTrips() {
        String out = FlareRedact.defaultPolicy().redactJson("{\"to\":\"ada@example.com\",\"password\":\"x\",\"n\":1.5}");
        Map<?, ?> parsed = (Map<?, ?>) Json.parse(out);
        assertEquals("***", parsed.get("password"));
        assertEquals(1.5, ((Number) parsed.get("n")).doubleValue());
        assertFalse(out.contains("ada@example.com"));
    }

    @Test
    void vaultRoundTripsWithOpaquePlaceholders() {
        Vault vault = Vault.create(RedactOptions.defaults());
        String redacted = vault.redactString("mail ada@example.com or ada@example.com");
        assertTrue(redacted.matches("mail \\[FR_EMAIL_[0-9a-f]{24}] or \\[FR_EMAIL_[0-9a-f]{24}]"), redacted);
        assertEquals(1, vault.size());
        assertEquals("mail ada@example.com or ada@example.com", vault.restoreString(redacted));
    }

    @Test
    void vaultAndLabelModeKeepTheKeyNameSchemeAndQuotes() {
        // Only the secret is replaced (SPEC sections 7 and 11): a model still sees
        // which variable holds it, and JSON text stays JSON.
        Vault vault = Vault.create(RedactOptions.defaults(), VaultOptions.readablePlaceholders());
        String[][] cases = {
            {"GITHUB_TOKEN=ghp_R4nd0mF4k3T0k3nF0rT3st1ngOnly0123456", "GITHUB_TOKEN=[GENERIC_ASSIGNMENT_1]"},
            {"{\"api_key\":\"abc123def456ghi789jkl\"}", "{\"api_key\":\"[GENERIC_ASSIGNMENT_2]\"}"},
            {"postgres://admin:s3cr3tPass@db.internal:5432/app", "postgres://admin:[URL_CREDENTIALS_1]@db.internal:5432/app"},
        };
        for (String[] c : cases) {
            String redacted = vault.redactString(c[0]);
            assertEquals(c[1], redacted);
            assertEquals(c[0], vault.restoreString(redacted));
        }
        Policy label = Policy.compile(RedactOptions.builder().mode(Mode.LABEL).build());
        assertEquals("DB_PASSWORD=[REDACTED:generic_assignment]", label.redactString("DB_PASSWORD=hunter2hunter2"));
    }

    private static Vault readableVault(String... secrets) {
        Vault vault = Vault.create(RedactOptions.defaults(), VaultOptions.readablePlaceholders());
        for (String secret : secrets) {
            vault.redact(Collections.singletonMap("password", secret));
        }
        return vault;
    }

    @Test
    void vaultHidesKnownValues() {
        Vault vault = readableVault();
        vault.redactString("my password: hunter2xyz");
        assertEquals("I set it to [GENERIC_ASSIGNMENT_1].", vault.redactString("I set it to hunter2xyz."));

        // Found later in the same input: in one text, and in a structure.
        vault = readableVault();
        String text = "is Tr0ub4dor-9 still valid? password: Tr0ub4dor-9";
        String redacted = vault.redactString(text);
        assertEquals("is [GENERIC_ASSIGNMENT_1] still valid? password: [GENERIC_ASSIGNMENT_1]", redacted);
        assertEquals(text, vault.restoreString(redacted));
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("notes", Arrays.asList("use blue-horse-42", 7));
        input.put("tags", new String[] {"blue-horse-42"});
        input.put("password", "blue-horse-42");
        Map<?, ?> out = (Map<?, ?>) readableVault().redact(input);
        assertEquals(Arrays.asList("use [SENSITIVE_KEY_1]", 7), out.get("notes"));
        assertArrayEquals(new String[] {"[SENSITIVE_KEY_1]"}, (String[]) out.get("tags"));
        assertEquals("[SENSITIVE_KEY_1]", out.get("password"));
    }

    @Test
    void knownValuesNeedFreeEdges() {
        String own = "[SENSITIVE_KEY_1]";
        String letter = new String(Character.toChars(0x1D400));
        String digit = new String(Character.toChars(0x1D7D9));
        String[][] cases = {
            {"hunter2xyz", "xhunter2xyz hunter2xyz_ 1hunter2xyz", "xhunter2xyz hunter2xyz_ 1hunter2xyz"},
            {"hunter2xyz", "\u00e9hunter2xyz hunter2xyz\ub85c \u8bbe\u4e3ahunter2xyz\u4e86",
                "\u00e9" + own + " " + own + "\ub85c \u8bbe\u4e3a" + own + "\u4e86"},
            {"hunter2xyz", "hunter2xyz\u0301 " + letter + "hunter2xyz hunter2xyz" + digit,
                own + "\u0301 " + letter + own + " " + own + digit},
            {"hunter2xyz", SMILE + "hunter2xyz" + SMILE + " \u00abhunter2xyz\u00bb", SMILE + own + SMILE + " \u00ab" + own + "\u00bb"},
            {repeat(SMILE, 6), "a" + repeat(SMILE, 6) + "b " + repeat(SMILE, 5), "a" + own + "b " + repeat(SMILE, 5)},
            {"\u043f\u0430\u0440\u043e\u043b\u044c", "\u043f\u0430\u0440\u043e\u043b\u044c", "\u043f\u0430\u0440\u043e\u043b\u044c"},
            {"\u043f\u0430\u0440\u043e\u043b\u044c1", "\u043f\u0430\u0440\u043e\u043b\u044c1", own},
            {"hunter2xyz", "{\"m\":\"a:\\nhunter2xyz\\\\nhunter2xyz\"}", "{\"m\":\"a:\\n" + own + "\\\\nhunter2xyz\"}"},
            {"nhunter2xyz", "{\"m\":\"a:\\nhunter2xyz\"}", "{\"m\":\"a:\\nhunter2xyz\"}"},
            {"nhunter2xyz", "DOMAIN\\nhunter2xyz", "DOMAIN\\" + own},
            {"48291377", "{\"n\":48291377,\"f\":[0.48291377],\"s\":\"\\\"48291377\"}",
                "{\"n\":48291377,\"f\":[0.48291377],\"s\":\"\\\"" + own + "\"}"},
        };
        for (String[] c : cases) {
            assertEquals(c[2], readableVault(c[0]).redactString(c[1]), c[0]);
        }
    }

    @Test
    void theLongestKnownValueWinsInAnyOrder() {
        List<String> secrets = Arrays.asList("-blue-horse", "-blue-horse-4", "-blue-horse-42x", "-blue-house", "-blue-");
        for (int i = 0; i < secrets.size(); i++) {
            Collections.rotate(secrets, 1);
            // The two longer values do not end at a word boundary in the first one.
            String want = "[SENSITIVE_KEY_" + (secrets.indexOf("-blue-horse") + 1) + "]-42 [SENSITIVE_KEY_"
                + (secrets.indexOf("-blue-horse-42x") + 1) + "] [SENSITIVE_KEY_" + (secrets.indexOf("-blue-") + 1) + "]hose";
            assertEquals(want, readableVault(secrets.toArray(new String[0]))
                .redactString("-blue-horse-42 -blue-horse-42x -blue-hose"), secrets.toString());
        }
    }

    @Test
    void knownValuesHaveALengthLimit() {
        for (String character : new String[] {"a", "\u00e9", SMILE}) {
            String longest = repeat(character, 8191) + "1";
            String tooLong = repeat(character, 8192) + "2";
            Vault vault = readableVault(longest, tooLong);
            assertEquals("- [SENSITIVE_KEY_1] -", vault.redactString("- " + longest + " -"));
            assertEquals("- " + tooLong + " -", vault.redactString("- " + tooLong + " -"));
        }
    }

    @Test
    void vaultLeavesItsPlaceholdersAlone() {
        Vault vault = readableVault();
        String text = "my password: hunter2xyz";
        String once = vault.redactString(text);
        assertEquals(once, vault.redactString(once));
        Object twice = vault.redact(Collections.singletonMap("password", "[GENERIC_ASSIGNMENT_1]"));
        assertEquals(Collections.singletonMap("password", "hunter2xyz"), vault.restore(twice));
        assertEquals(text, vault.restoreString(once));
        assertEquals(1, vault.size());
    }

    @Test
    void placeholdersInsideANewValueStay() {
        // Also when it was minted earlier in the same input.
        Vault vault = readableVault();
        String out = vault.redactString("password: hunter2xyz\npassword: [GENERIC_ASSIGNMENT_1]-x9");
        assertEquals("password: [GENERIC_ASSIGNMENT_1]\npassword: [GENERIC_ASSIGNMENT_1][GENERIC_ASSIGNMENT_2]", out);
        assertEquals("password: hunter2xyz\npassword: hunter2xyz-x9", vault.restoreString(out));

        // The value is split before its parts are stored: the second part reads
        // like the placeholder that the first one gets.
        vault = readableVault("hunter2xyz");
        Object redacted = vault.redact(Collections.singletonMap("password",
            "\u00e9[SENSITIVE_KEY_1]y[SENSITIVE_KEY_2]z[SENSITIVE_KEY_1]"));
        assertEquals(Collections.singletonMap("password",
            "[SENSITIVE_KEY_2][SENSITIVE_KEY_1][SENSITIVE_KEY_3][SENSITIVE_KEY_1]"), redacted);
        assertEquals(Collections.singletonMap("password", "\u00e9hunter2xyzy[SENSITIVE_KEY_2]zhunter2xyz"),
            vault.restore(redacted));
    }

    @Test
    void fixedWordsStay() {
        Map<String, Object> input = new LinkedHashMap<>();
        Map<String, Object> want = new LinkedHashMap<>();
        for (String key : new String[] {"role", "type", "status", "tool_choice", "truncation"}) {
            input.put(key, "assistant");
            want.put(key, "assistant");
        }
        input.put("Role", "assistant");
        want.put("Role", "[SENSITIVE_KEY_1]");
        input.put("nested", Collections.singletonMap("type", Arrays.asList("assistant")));
        want.put("nested", Collections.singletonMap("type", Arrays.asList("[SENSITIVE_KEY_1]")));
        Vault vault = readableVault("assistant");
        assertEquals(want, vault.redact(input));
        assertEquals(Collections.singletonMap("role", "an [SENSITIVE_KEY_1]"),
            vault.redact(Collections.singletonMap("role", "an assistant")));
    }

    @Test
    void storingNestedValuesStaysFast() {
        // Every value of the second call is a start of all those of the first.
        Vault vault = readableVault();
        assertTimeout(Duration.ofSeconds(30), () -> {
            for (int shortest : new int[] {1004, 4}) {
                List<String> secrets = new ArrayList<>();
                for (int i = 0; i < 1000; i++) {
                    secrets.add(repeat("a!", shortest + i));
                }
                vault.redact(Collections.singletonMap("password", secrets));
            }
        });
        assertEquals("[SENSITIVE_KEY_497]", vault.redactString(repeat("a!", 1500)));
    }

    @Test
    void manyKnownValuesStayFast() {
        Vault vault = readableVault();
        for (int i = 0; i < 5000; i++) {
            vault.redact(Collections.singletonMap("password", String.format("customer-%06d", i)));
        }
        String line = "customer-004999 met customer-x99999 ";
        int lines = (1 << 20) / line.length();
        String text = repeat(line, lines);
        assertTimeout(Duration.ofSeconds(30),
            () -> assertEquals(repeat("[SENSITIVE_KEY_5000] met customer-x99999 ", lines), vault.redactString(text)));
    }

    @Test
    void anOriginalCanReadLikeALaterPlaceholder() {
        Vault vault = readableVault("[SENSITIVE_KEY_2]");
        assertEquals("see [SENSITIVE_KEY_1] now", vault.redactString("see [SENSITIVE_KEY_2] now"));
        vault.redact(Collections.singletonMap("password", "other-value"));
        assertEquals("see [SENSITIVE_KEY_2] now", vault.redactString("see [SENSITIVE_KEY_2] now"));
    }

    @Test
    void nestedKnownValuesStayFast() {
        // Each value is a start of the next, and none of them may be cut out of the text.
        Vault vault = Vault.create(RedactOptions.builder().only("email").build());
        for (int i = 0; i < 1000; i++) {
            vault.redact(Collections.singletonMap("password", repeat("1", 7 + i)));
        }
        String text = repeat("1", 1 << 19);
        assertTimeout(Duration.ofSeconds(30), () -> assertEquals(text, vault.redactString(text)));
    }

    @Test
    void vaultHidesKnownValuesConcurrently() throws Exception {
        Vault vault = readableVault();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try {
            List<Future<?>> workers = new ArrayList<>();
            for (int worker = 0; worker < 8; worker++) {
                String prefix = "pass-" + worker + "-word-";
                workers.add(pool.submit(() -> {
                    for (int i = 0; i < 50; i++) {
                        String text = "it is " + prefix + i + ", password: " + prefix + i;
                        String redacted = vault.redactString(text);
                        assertFalse(redacted.contains(prefix), redacted);
                        assertEquals(text, vault.restoreString(redacted));
                    }
                }));
            }
            for (Future<?> worker : workers) {
                worker.get();
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(400, vault.size());
    }

    @Test
    void vaultRefusesDuplicatePlaceholders() {
        Vault vault = Vault.create(RedactOptions.defaults(), VaultOptions.customPlaceholders((id, n) -> "[X]"));
        assertThrows(FlareRedactException.class, () -> vault.redactString("ada@example.com grace@example.org"));
    }

    @Test
    void restoringIntoJsonEscapesOriginals() {
        Vault vault = Vault.create(RedactOptions.builder().terms("Q\"uo").build(), VaultOptions.readablePlaceholders());
        assertEquals("say [CUSTOM_TERM_1]", vault.redactString("say Q\"uo"));
        assertEquals("[\"Q\\\"uo\", 1]", vault.restoreString("[\"[CUSTOM_TERM_1]\", 1]"));
        assertEquals("said Q\"uo", vault.restoreString("said [CUSTOM_TERM_1]"));
        assertTrue(Restorers.isJsonDocument(" {\"a\":1}"));
        assertFalse(Restorers.isJsonDocument("{ not json"));
    }

    @Test
    void streamRestorerHandlesSplitPlaceholders() {
        Session session = new Session(RedactOptions.defaults(), VaultOptions.readablePlaceholders());
        assertEquals("write to [EMAIL_1]", session.redactString("write to ada@example.com"));
        StreamRestorer stream = session.stream();
        StringBuilder out = new StringBuilder();
        for (String chunk : new String[] {"Sure, [EM", "AIL", "_1] is", " set [EMA"}) {
            out.append(stream.push(chunk));
        }
        out.append(stream.flush());
        assertEquals("Sure, ada@example.com is set [EMA", out.toString());
        session.reset();
        assertEquals(0, session.vault().size());
    }

    @Test
    void wireOptionsRoundTrip() {
        RedactOptions options = RedactOptions.fromJson("{\"enable\":[\"phone\"],\"mode\":\"label\",\"redactKeys\":[\"a\"],"
            + "\"terms\":{\"Atlas\":\"[P]\",\"Orion\":\"[Q]\"},\"minConfidence\":0.5,\"limits\":{\"maxFindings\":10}}");
        assertEquals(Mode.LABEL, options.mode());
        assertEquals(10, options.maxFindings());
        assertEquals(options.toJson(), RedactOptions.fromJson(options.toJson()).toJson());
        assertThrows(IllegalArgumentException.class, () -> RedactOptions.fromJson("{\"nope\":1}"));
        assertThrows(IllegalArgumentException.class, () -> RedactOptions.fromJson("{\"only\":\"email\"}"));
    }

    @Test
    void packLoadingIsStrict() {
        assertThrows(PackException.class, () -> pack(detector("(?=a)b")));
        assertThrows(PackException.class, () -> pack(detector("\\d+")));
        assertThrows(PackException.class, () -> pack(detector("a*")));
        assertThrows(PackException.class, () -> pack(detector("^a")));
        assertThrows(PackException.class, () -> pack(
            "{\"id\":\"t\",\"label\":\"T\",\"why\":\"w\",\"pattern\":\"a\",\"validators\":[{\"name\":\"nope\"}],"
                + "\"mask\":{\"type\":\"fixed\"},\"default\":true,\"risk\":\"high\",\"confidence\":0.9}"));
        assertThrows(PackException.class, () -> Pack.load("{\"spec\":\"FRS-2\",\"detectors\":[]}"));
        assertEquals(148, Pack.core().detectors().size());
    }

    @Test
    void firstUnitFilterMatchesTheFullScan() {
        String[] patterns = {"[A-Z]{2}[0-9]{2}", "(?:ab|cd)+e", "[^a-z]x", "{{L}}{3}", "(?:x)?y", "\\x41\\u00e9"};
        String subject = "xx AB12 abcde cdabe 9x Éx" + SMILE + "x Aé café y xy";
        for (String source : patterns) {
            for (String flags : new String[] {"", "i"}) {
                Pattern compiled = Pattern.of(source, flags);
                List<String> fast = new ArrayList<>();
                for (int[] span : compiled.withFirst.spans(subject)) {
                    fast.add(span[0] + "-" + span[1]);
                }
                List<String> slow = new ArrayList<>();
                for (int[] span : compiled.without.spans(subject)) {
                    slow.add(span[0] + "-" + span[1]);
                }
                assertEquals(slow, fast, source + " /" + flags);
            }
        }
    }

    /** One pattern compiled twice: with and without the first-unit filter. */
    private static final class Pattern {
        final Detector withFirst;
        final Detector without;

        private Pattern(Detector withFirst, Detector without) {
            this.withFirst = withFirst;
            this.without = without;
        }

        static Pattern of(String source, String flags) {
            Detector.Builder fast = new Detector.Builder();
            fast.pattern = Pack.compile(source, flags, "test", true);
            fast.first = FirstSet.of(source, flags.equals("i"));
            Detector.Builder slow = new Detector.Builder();
            slow.pattern = fast.pattern;
            return new Pattern(new Detector(fast), new Detector(slow));
        }
    }
}
