using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Xunit;

namespace FlareRedact.Tests
{
    public class EngineTests
    {
        private const string Smile = "\U0001F600";

        private static bool LibraryIsNet8 =>
            typeof(Policy).Assembly.GetCustomAttribute<TargetFrameworkAttribute>()?.FrameworkName.StartsWith(".NETCoreApp") == true;

        private static string Repeat(string s, int n) => new StringBuilder(s.Length * n).Insert(0, s, n).ToString();

        private static Pack MakePack(string detector) =>
            Pack.Load("{\"spec\":\"FRS-1\",\"id\":\"test\",\"version\":\"1\",\"detectors\":[" + detector + "]}");

        private static string MakeDetector(string pattern, string flags = "") =>
            "{\"id\":\"t\",\"label\":\"T\",\"why\":\"w\",\"pattern\":" + Json.Stringify(pattern)
            + (flags.Length > 0 ? ",\"flags\":\"" + flags + "\"" : "")
            + ",\"mask\":{\"type\":\"fixed\"},\"default\":true,\"risk\":\"high\",\"confidence\":0.9}";

        private static Policy WithPattern(string pattern, string flags = "") =>
            Policy.Compile(new RedactOptions { Pack = MakePack(MakeDetector(pattern, flags)) });

        [Fact]
        public void MasksTheDefaults()
        {
            string output = Redactor.RedactString("contact ada@example.com now");
            Assert.DoesNotContain("ada@example.com", output);
            Assert.StartsWith("contact ", output);
            Assert.EndsWith(" now", output);
            Assert.True(Redactor.IsClean("the quick brown fox"));
            Assert.False(Redactor.IsClean("AKIAIOSFODNN7EXAMPLE"));
        }

        [Fact]
        public void InputLimitCountsUtf16Units()
        {
            string text = "üüüü" + Smile + Smile;
            Assert.Equal(8, text.Length);
            Assert.Equal(text, Policy.Compile(new RedactOptions { MaxInputLength = 8 }).RedactString(text));
            Policy over = Policy.Compile(new RedactOptions { MaxInputLength = 7 });
            Assert.Throws<RedactionLimitException>(() => over.RedactString(text));
        }

        [Fact]
        public void TooManyFindingsFailClosed()
        {
            Policy policy = Policy.Compile(new RedactOptions { MaxFindings = 3 });
            Assert.Throws<RedactionLimitException>(() => policy.RedactString(Repeat("ada@example.com ", 4)));
        }

        [Fact]
        public void DeepRepetitionDoesNotExhaustTheStack()
        {
            // .NET's regex engines keep backtracking state on the heap, so a long run that
            // overflows a recursive matcher's stack is just a long run here.
            Policy policy = WithPattern("(?:a|b)+x");
            string text = Repeat("ab", 1_000_000) + "x";
            Assert.Equal("***", policy.RedactString(text));
        }

        [Fact]
        public void KeyedModesNeedASecret()
        {
            Assert.Throws<FlareRedactException>(() => Policy.Compile(new RedactOptions { Mode = Mode.Hash }));
            Policy hash = Policy.Compile(new RedactOptions { Mode = Mode.Hash, TransformSecret = "k" });
            string output = hash.RedactString("mail ada@example.com");
            Assert.Matches("^mail email_[0-9a-f]{32}$", output);
            Assert.Equal(output, hash.RedactString("mail ada@example.com"));
        }

        [Fact]
        public void LabelAndFixedMasks()
        {
            Assert.Equal("mail [REDACTED:email]", Policy.Compile(new RedactOptions { Mode = Mode.Label }).RedactString("mail ada@example.com"));
            Assert.Equal("mail #", Policy.Compile(new RedactOptions { Mask = "#" }).RedactString("mail ada@example.com"));
            Policy custom = Policy.Compile(new RedactOptions { MaskFunction = (value, d) => "<" + d.Id + ":" + value.Length + ">" });
            Assert.Equal("mail <email:15>", custom.RedactString("mail ada@example.com"));
        }

        [Fact]
        public void ZeroWidthSplicesAreCovered()
        {
            string output = Redactor.RedactString("key AKIA​IOSFODNN7EXAMPLE end");
            Assert.DoesNotContain("IOSFODNN7", output);
            Assert.StartsWith("key ", output);
            Assert.EndsWith(" end", output);
        }

        [Fact]
        public void TermsRespectUnicodeWordBoundaries()
        {
            Policy policy = Policy.Compile(new RedactOptions
            {
                Terms = { "Bluebird", new Term("istanbul", "[CITY]"), "café" },
            });
            Assert.Equal("*** and Bluebirds", policy.RedactString("Bluebird and Bluebirds"));
            Assert.Equal("[CITY]!", policy.RedactString("İSTANBUL!"));
            // A combining mark or an astral letter next to the term makes it part of a word.
            string astral = char.ConvertFromUtf32(0x10400);
            Assert.Equal("bluebird́", policy.RedactString("bluebird́"));
            Assert.Equal(astral + "bluebird", policy.RedactString(astral + "bluebird"));
            Assert.Equal(Smile + "***", policy.RedactString(Smile + "bluebird"));
        }

        [Fact]
        public void TermsCanBeCaseSensitive()
        {
            Policy policy = Policy.Compile(new RedactOptions { Terms = { "Atlas" }, TermsCaseSensitive = true });
            Assert.Equal("*** atlas", policy.RedactString("Atlas atlas"));
        }

        [Fact]
        public void CaseFoldingUsesTheBundledTable()
        {
            Assert.Contains(0x212A, CaseFolding.Orbit('k')!);
            Assert.Equal(new[] { 'I', 'i', 0x130, 0x131 }, CaseFolding.Orbit(0x131));
            Assert.NotNull(CaseFolding.Orbit(0x1C89));
            Assert.Null(CaseFolding.Orbit('1'));
            Assert.Equal("*** ***", WithPattern("secret[0-9]", "i").RedactString("SECRET1 ſecret2"));
        }

        [Fact]
        public void PatternsMoveByCodePoint()
        {
            // An astral code point is one character to every pattern, as with JavaScript's u flag.
            Assert.Equal(Smile + "a", WithPattern(".{3}").RedactString(Smile + "a"));
            Assert.Equal("***", WithPattern(".{3}").RedactString(Smile + "ab"));
            Assert.Equal("***", WithPattern("{{ANY}}x").RedactString(Smile + "x"));
            Assert.Equal("a ***", WithPattern("[^a ]x").RedactString("a " + Smile + "x"));
            Assert.Equal("q ***", WithPattern("[\U0001F600-\U0001F64F]+").RedactString("q \U0001F600\U0001F64F"));
            Assert.Equal("***", WithPattern("{{L}}{2}").RedactString(char.ConvertFromUtf32(0x10400) + "a"));
            // A lone surrogate in the text is one character too, and a match never starts inside a pair.
            Assert.Equal("*** z", WithPattern("[^ ]x").RedactString("\uD83Dx z"));
            Assert.Equal(Smile, WithPattern("\uDE00").RedactString(Smile));
            Assert.Equal("***!", WithPattern("[\uD800-\uDBFF]").RedactString("\uD83D!"));
            Assert.Equal(Smile, WithPattern("[\uD800-\uDBFF]").RedactString(Smile));
        }

        [Fact]
        public void TranslatedPatternsKeepJavaScriptMeaning()
        {
            // $ is the end of input, not "before a final newline".
            Regex end = new Regex(PatternTranslator.Translate("a$", false));
            Assert.Matches(end, "a");
            Assert.DoesNotMatch(end, "a\n");
            // \d and \w are ASCII, \s is JavaScript's whitespace.
            Assert.DoesNotMatch(new Regex("^" + PatternTranslator.Translate("\\d", false) + "$"), "٣");
            Assert.DoesNotMatch(new Regex("^" + PatternTranslator.Translate("\\w", false) + "$"), "é");
            Assert.Matches(new Regex(PatternTranslator.Translate("\\s", false)), "﻿");
            Assert.DoesNotMatch(new Regex(PatternTranslator.Translate("\\s", false)), "\u0085");
            // Under /iu, \w takes in the long s and the Kelvin sign, and \W leaves them out.
            Assert.Matches(new Regex(PatternTranslator.Translate("\\w", true)), "K");
            Assert.DoesNotMatch(new Regex(PatternTranslator.Translate("[\\W]", true)), "ſ");
            Assert.DoesNotMatch(new Regex(PatternTranslator.Translate("\\W", true)), "s");
            Assert.Throws<ArgumentException>(() => PatternTranslator.Translate("[ab", false));
        }

        [Fact]
        public void SensitiveKeysAreNormalised()
        {
            var input = new Dictionary<string, object?>
            {
                ["PASSWORD"] = "hunter2",
                ["Şifrə"] = "x1",
                ["Passwort"] = "x2",
                ["note"] = "fine",
            };
            var output = (IDictionary<string, object?>)Redactor.Redact(input)!;
            Assert.Equal("***", output["PASSWORD"]);
            Assert.Equal("***", output["Şifrə"]);
            Assert.Equal("***", output["Passwort"]);
            Assert.Equal("fine", output["note"]);

            var custom = new Dictionary<string, object?> { ["INTERNAL_ID"] = "42", ["password"] = "kept" };
            var named = (IDictionary<string, object?>)Policy.Compile(new RedactOptions { KeyNames = new[] { "internal_id" } }).Redact(custom)!;
            Assert.Equal("***", named["INTERNAL_ID"]);
            Assert.Equal("kept", named["password"]);
            var none = (IDictionary<string, object?>)Policy.Compile(new RedactOptions { KeyNames = new List<string>() }).Redact(custom)!;
            Assert.Equal("kept", none["password"]);
        }

        [Fact]
        public void ScanReportsPathsAndPositions()
        {
            var input = new Dictionary<string, object?>
            {
                ["user"] = new Dictionary<string, object?> { ["email"] = "x ada@example.com", ["password"] = "hunter2" },
                ["items"] = new List<object?> { "a", "line one\nmail grace@example.org" },
            };
            IReadOnlyList<Finding> findings = Policy.Compile(new RedactOptions { IncludeValues = true }).Scan(input);
            Assert.Equal(3, findings.Count);
            Assert.Equal("user.email", findings[0].Path);
            Assert.Equal(2, findings[0].Start);
            Assert.Equal("ada@example.com", findings[0].Value);
            Assert.Equal("user.password", findings[1].Path);
            Assert.Equal(-1, findings[1].Start);
            Assert.Equal("sensitive_key", findings[1].Detector);
            Assert.Equal("items[1]", findings[2].Path);
            Assert.Equal(2, findings[2].Line);
            Assert.Equal(6, findings[2].Column);
            Assert.Null(Redactor.Scan(input)[0].Value);
            Assert.Null(Redactor.Scan("ada@example.com")[0].Path);
            Summary summary = Redactor.Summarize(input);
            Assert.Equal(3, summary.Total);
            Assert.Equal(2, summary.ByDetector["email"]);
            Assert.Equal(3, summary.ByRisk.Values.Sum());
        }

        [Fact]
        public void StructuredValuesKeepTheirShapeAndCycles()
        {
            var list = new List<object?> { "ada@example.com" };
            list.Add(list);
            var node = new Dictionary<string, object?>
            {
                ["list"] = list,
                ["n"] = 42,
                ["arr"] = new[] { "grace@example.org" },
                ["ids"] = new Dictionary<int, object?> { [7] = "ada@example.com" },
            };
            var output = (IDictionary<string, object?>)Redactor.Redact(node)!;
            var outList = (List<object?>)output["list"]!;
            Assert.DoesNotContain("ada@", (string)outList[0]!);
            Assert.Same(outList, outList[1]);
            Assert.Equal(42, output["n"]);
            Assert.IsType<string[]>(output["arr"]);
            Assert.DoesNotContain("grace@", ((string[])output["arr"]!)[0]);
            var ids = (Dictionary<object, object?>)output["ids"]!;
            Assert.DoesNotContain("ada@", (string)ids[7]!);
            Assert.Single(Redactor.Scan(list));
            // Your own classes are not walked: serialise them and use RedactJson.
            Assert.Empty(Redactor.Scan(new { Email = "ada@example.com" }));
        }

        [Fact]
        public void TooDeepNestingIsRefused()
        {
            object? value = "x";
            for (int i = 0; i < 1100; i++) value = new List<object?> { value };
            Assert.Throws<FlareRedactException>(() => Redactor.Redact(value));
            Assert.Throws<FlareRedactException>(() => Redactor.Scan(value));
        }

        [Fact]
        public void RedactJsonRoundTrips()
        {
            string output = Redactor.DefaultPolicy.RedactJson("{\"to\":\"ada@example.com\",\"password\":\"x\",\"n\":1.5}");
            var parsed = (IDictionary<string, object?>)Json.Parse(output)!;
            Assert.Equal("***", parsed["password"]);
            Assert.Equal(1.5, parsed["n"]);
            Assert.DoesNotContain("ada@example.com", output);
            Assert.Throws<FormatException>(() => Redactor.RedactJson("{nope"));
        }

        [Fact]
        public void SystemTextJsonValuesAreRedactedOnNet8()
        {
            if (!LibraryIsNet8) return;
            JsonNode node = JsonNode.Parse("{\"user\":{\"email\":\"ada@example.com\",\"password\":\"hunter2\"},\"n\":3}")!;
            var redacted = Assert.IsAssignableFrom<JsonObject>(Redactor.Redact(node));
            Assert.Equal("***", (string?)redacted["user"]!["password"]);
            Assert.DoesNotContain("ada@", (string?)redacted["user"]!["email"]);
            Assert.Equal(3, (int)redacted["n"]!);
            Assert.Equal("ada@example.com", (string?)node["user"]!["email"]);
            Assert.Equal(2, Redactor.Scan(node).Count);

            using JsonDocument document = JsonDocument.Parse("[\"mail ada@example.com\"]");
            var element = Assert.IsType<JsonElement>(Redactor.Redact(document.RootElement));
            Assert.DoesNotContain("ada@", element[0].GetString());
        }

        [Fact]
        public void VaultRoundTripsWithOpaquePlaceholders()
        {
            Vault vault = Vault.Create();
            string redacted = vault.RedactString("mail ada@example.com or ada@example.com");
            Assert.Matches(@"^mail \[FR_EMAIL_[0-9a-f]{24}] or \[FR_EMAIL_[0-9a-f]{24}]$", redacted);
            Assert.Equal(1, vault.Count);
            Assert.Equal("mail ada@example.com or ada@example.com", vault.RestoreString(redacted));
        }

        [Fact]
        public void VaultRefusesDuplicatePlaceholders()
        {
            Vault vault = Vault.Create(null, VaultOptions.CustomPlaceholders((id, n) => "[X]"));
            Assert.Throws<FlareRedactException>(() => vault.RedactString("ada@example.com grace@example.org"));
        }

        [Fact]
        public void RestoringIntoJsonEscapesOriginals()
        {
            Vault vault = Vault.Create(new RedactOptions { Terms = { "Q\"uo" } }, VaultOptions.ReadablePlaceholders);
            Assert.Equal("say [CUSTOM_TERM_1]", vault.RedactString("say Q\"uo"));
            Assert.Equal("[\"Q\\\"uo\", 1]", vault.RestoreString("[\"[CUSTOM_TERM_1]\", 1]"));
            Assert.Equal("said Q\"uo", vault.RestoreString("said [CUSTOM_TERM_1]"));
            Assert.True(Restorers.IsJsonDocument(" {\"a\":1}"));
            Assert.False(Restorers.IsJsonDocument("{ not json"));
            var map = (IDictionary<string, object?>)Redactor.Restore(new Dictionary<string, object?> { ["a"] = "[P]" },
                new[] { new KeyValuePair<string, string>("[P]", "x") })!;
            Assert.Equal("x", map["a"]);
        }

        [Fact]
        public void StreamRestorerHandlesSplitPlaceholders()
        {
            var session = new Session(null, VaultOptions.ReadablePlaceholders);
            Assert.Equal("write to [EMAIL_1]", session.RedactString("write to ada@example.com"));
            StreamRestorer stream = session.Stream();
            var output = new StringBuilder();
            foreach (string chunk in new[] { "Sure, [EM", "AIL", "_1] is", " set [EMA" }) output.Append(stream.Push(chunk));
            output.Append(stream.Flush());
            Assert.Equal("Sure, ada@example.com is set [EMA", output.ToString());
            session.Reset();
            Assert.Equal(0, session.Vault.Count);
        }

        [Fact]
        public void VaultIsSafeAcrossThreads()
        {
            Vault vault = Vault.Create(null, VaultOptions.ReadablePlaceholders);
            System.Threading.Tasks.Parallel.For(0, 200, i => vault.RedactString("user" + (i % 20) + "@example.com"));
            Assert.Equal(20, vault.Count);
            Assert.Equal(20, vault.Entries.Select(e => e.Key).Distinct().Count());
        }

        private static Dictionary<string, object?> Password(string secret) => new Dictionary<string, object?> { ["password"] = secret };

        private static Vault ReadableVault(params string[] secrets)
        {
            Vault vault = Vault.Create(null, VaultOptions.ReadablePlaceholders);
            foreach (string secret in secrets) vault.Redact(Password(secret));
            return vault;
        }

        [Fact]
        public void VaultHidesKnownValues()
        {
            Vault vault = ReadableVault();
            vault.RedactString("my password: hunter2xyz");
            Assert.Equal("I set it to [GENERIC_ASSIGNMENT_1].", vault.RedactString("I set it to hunter2xyz."));

            // Found later in the same input: in one text, and in a structure.
            vault = ReadableVault();
            const string Text = "is Tr0ub4dor-9 still valid? password: Tr0ub4dor-9";
            string redacted = vault.RedactString(Text);
            Assert.Equal("is [GENERIC_ASSIGNMENT_1] still valid? password: [GENERIC_ASSIGNMENT_1]", redacted);
            Assert.Equal(Text, vault.RestoreString(redacted));
            var output = (IDictionary<string, object?>)ReadableVault().Redact(new Dictionary<string, object?>
            {
                ["notes"] = new List<object?> { "use blue-horse-42", 7 },
                ["tags"] = new[] { "blue-horse-42" },
                ["password"] = "blue-horse-42",
            })!;
            Assert.Equal(new List<object?> { "use [SENSITIVE_KEY_1]", 7 }, output["notes"]);
            Assert.Equal(new[] { "[SENSITIVE_KEY_1]" }, output["tags"]);
            Assert.Equal("[SENSITIVE_KEY_1]", output["password"]);
        }

        [Fact]
        public void VaultHidesKnownValuesInSystemTextJson()
        {
            if (!LibraryIsNet8) return;
            const string Input = "{\"note\":\"use blue-horse-42\",\"password\":\"blue-horse-42\",\"role\":\"blue-horse-42\"}";
            const string Want = "{\"note\":\"use [SENSITIVE_KEY_1]\",\"password\":\"[SENSITIVE_KEY_1]\",\"role\":\"blue-horse-42\"}";
            Assert.Equal(Want, ((JsonNode)ReadableVault().Redact(JsonNode.Parse(Input))!).ToJsonString());
            using JsonDocument document = JsonDocument.Parse(Input);
            Assert.Equal(Want, ((JsonElement)ReadableVault().Redact(document.RootElement)!).GetRawText());
        }

        [Theory]
        [InlineData("hunter2xyz", "xhunter2xyz hunter2xyz_ 1hunter2xyz", "xhunter2xyz hunter2xyz_ 1hunter2xyz")]
        [InlineData("hunter2xyz", "éhunter2xyz hunter2xyz로 设为hunter2xyz了", "é* *로 设为*了")]
        [InlineData("hunter2xyz", "hunter2xyz\u0301 \U0001D400hunter2xyz hunter2xyz\U0001D7D9", "*\u0301 \U0001D400* *\U0001D7D9")]
        [InlineData("48291377", "{\"n\":48291377,\"f\":[0.48291377],\"s\":\"\\\"48291377\"}", "{\"n\":48291377,\"f\":[0.48291377],\"s\":\"\\\"*\"}")]
        [InlineData("hunter2xyz", Smile + "hunter2xyz" + Smile + " «hunter2xyz»", Smile + "*" + Smile + " «*»")]
        [InlineData(Smile + Smile + Smile + Smile + Smile + Smile, "a" + Smile + Smile + Smile + Smile + Smile + Smile + "b", "a*b")]
        [InlineData("пароль", "пароль", "пароль")]
        [InlineData("пароль1", "пароль1", "*")]
        [InlineData("hunter2xyz", "{\"m\":\"a:\\nhunter2xyz\\\\nhunter2xyz\"}", "{\"m\":\"a:\\n*\\\\nhunter2xyz\"}")]
        [InlineData("nhunter2xyz", "{\"m\":\"a:\\nhunter2xyz\"}", "{\"m\":\"a:\\nhunter2xyz\"}")]
        [InlineData("nhunter2xyz", "DOMAIN\\nhunter2xyz", "DOMAIN\\*")]
        public void KnownValuesNeedFreeEdges(string secret, string text, string want) =>
            Assert.Equal(want.Replace("*", "[SENSITIVE_KEY_1]"), ReadableVault(secret).RedactString(text));

        [Fact]
        public void TheLongestKnownValueWinsInAnyOrder()
        {
            var secrets = new List<string> { "-blue-horse", "-blue-horse-4", "-blue-horse-42x", "-blue-house", "-blue-" };
            for (int i = 0; i < secrets.Count; i++)
            {
                secrets.Add(secrets[0]);
                secrets.RemoveAt(0);
                string Name(string secret) => "[SENSITIVE_KEY_" + (secrets.IndexOf(secret) + 1) + "]";
                // The two longer values do not end at a word boundary in the first one.
                Assert.Equal(Name("-blue-horse") + "-42 " + Name("-blue-horse-42x") + " " + Name("-blue-") + "hose",
                    ReadableVault(secrets.ToArray()).RedactString("-blue-horse-42 -blue-horse-42x -blue-hose"));
            }
        }

        [Theory]
        [InlineData("a")]
        [InlineData("é")]
        [InlineData(Smile)]
        public void KnownValuesHaveALengthLimit(string character)
        {
            string longest = Repeat(character, 8191) + "1";
            string tooLong = Repeat(character, 8192) + "2";
            Vault vault = ReadableVault(longest, tooLong);
            Assert.Equal("- [SENSITIVE_KEY_1] -", vault.RedactString("- " + longest + " -"));
            Assert.Equal("- " + tooLong + " -", vault.RedactString("- " + tooLong + " -"));
        }

        [Fact]
        public void VaultLeavesItsPlaceholdersAlone()
        {
            Vault vault = ReadableVault();
            const string Text = "my password: hunter2xyz";
            string once = vault.RedactString(Text);
            Assert.Equal(once, vault.RedactString(once));
            var twice = (IDictionary<string, object?>)vault.Restore(vault.Redact(Password("[GENERIC_ASSIGNMENT_1]")))!;
            Assert.Equal("hunter2xyz", twice["password"]);
            Assert.Equal(Text, vault.RestoreString(once));
            Assert.Equal(1, vault.Count);
        }

        [Fact]
        public void AnOriginalCanReadLikeALaterPlaceholder()
        {
            Vault vault = ReadableVault("[SENSITIVE_KEY_2]");
            Assert.Equal("see [SENSITIVE_KEY_1] now", vault.RedactString("see [SENSITIVE_KEY_2] now"));
            vault.Redact(Password("other-value"));
            Assert.Equal("see [SENSITIVE_KEY_2] now", vault.RedactString("see [SENSITIVE_KEY_2] now"));
        }

        [Fact]
        public void PlaceholdersInsideANewValueStay()
        {
            // Also when it was minted earlier in the same input.
            Vault vault = ReadableVault();
            string output = vault.RedactString("password: hunter2xyz\npassword: [GENERIC_ASSIGNMENT_1]-x9");
            Assert.Equal("password: [GENERIC_ASSIGNMENT_1]\npassword: [GENERIC_ASSIGNMENT_1][GENERIC_ASSIGNMENT_2]", output);
            Assert.Equal("password: hunter2xyz\npassword: hunter2xyz-x9", vault.RestoreString(output));

            // The value is split before its parts are stored: the second part reads like the
            // placeholder that the first one gets.
            vault = ReadableVault("hunter2xyz");
            object? redacted = vault.Redact(Password("é[SENSITIVE_KEY_1]y[SENSITIVE_KEY_2]z[SENSITIVE_KEY_1]"));
            Assert.Equal(Password("[SENSITIVE_KEY_2][SENSITIVE_KEY_1][SENSITIVE_KEY_3][SENSITIVE_KEY_1]"), redacted);
            Assert.Equal(Password("éhunter2xyzy[SENSITIVE_KEY_2]zhunter2xyz"), vault.Restore(redacted));
        }

        [Fact]
        public void FixedWordsStay()
        {
            const string Own = "[SENSITIVE_KEY_1]";
            var output = (IDictionary<string, object?>)ReadableVault("assistant").Redact(new Dictionary<string, object?>
            {
                ["role"] = "assistant",
                ["type"] = "assistant",
                ["status"] = "assistant",
                ["tool_choice"] = "assistant",
                ["truncation"] = "assistant",
                ["Role"] = "assistant",
                ["nested"] = new Dictionary<string, string> { ["role"] = "assistant", ["type"] = "an assistant" },
                ["list"] = new Dictionary<string, object?> { ["type"] = new[] { "assistant" } },
            })!;
            foreach (string key in new[] { "role", "type", "status", "tool_choice", "truncation" }) Assert.Equal("assistant", output[key]);
            Assert.Equal(Own, output["Role"]);
            Assert.Equal(new Dictionary<string, object?> { ["role"] = "assistant", ["type"] = "an " + Own }, output["nested"]);
            Assert.Equal(new[] { Own }, ((IDictionary<string, object?>)output["list"]!)["type"]);
        }

        [Fact]
        public void StoringNestedValuesStaysFast()
        {
            // Every value of the second call is a start of all those of the first.
            Vault vault = ReadableVault();
            var watch = System.Diagnostics.Stopwatch.StartNew();
            foreach (int shortest in new[] { 1004, 4 })
            {
                vault.Redact(new Dictionary<string, object?>
                {
                    ["password"] = Enumerable.Range(shortest, 1000).Select(count => Repeat("a!", count)).ToArray(),
                });
            }
            Assert.True(watch.Elapsed.TotalSeconds < 30, "two calls with 1,000 nested values took " + watch.Elapsed);
            Assert.Equal("[SENSITIVE_KEY_497]", vault.RedactString(Repeat("a!", 1500)));
        }

        [Fact]
        public void ManyKnownValuesStayFast()
        {
            Vault vault = ReadableVault(Enumerable.Range(0, 5000).Select(i => "customer-" + i.ToString("D6")).ToArray());
            const string Line = "customer-004999 met customer-x99999 ";
            int lines = (1 << 20) / Line.Length;
            string text = Repeat(Line, lines);
            var watch = System.Diagnostics.Stopwatch.StartNew();
            string output = vault.RedactString(text);
            Assert.True(watch.Elapsed.TotalSeconds < 30, "5,000 values over 1 MB took " + watch.Elapsed);
            Assert.Equal(Repeat("[SENSITIVE_KEY_5000] met customer-x99999 ", lines), output);
        }

        [Fact]
        public void NestedKnownValuesStayFast()
        {
            // Each value is a start of the next, and none of them may be cut out of the text.
            Vault vault = Vault.Create(new RedactOptions { Only = { "email" } });
            for (int i = 0; i < 1000; i++) vault.Redact(Password(Repeat("1", 7 + i)));
            string text = Repeat("1", 1 << 19);
            var watch = System.Diagnostics.Stopwatch.StartNew();
            Assert.Equal(text, vault.RedactString(text));
            Assert.True(watch.Elapsed.TotalSeconds < 30, "1,000 nested values over 512 KB took " + watch.Elapsed);
        }

        [Fact]
        public void VaultHidesKnownValuesAcrossThreads()
        {
            Vault vault = ReadableVault();
            System.Threading.Tasks.Parallel.For(0, 400, i =>
            {
                string secret = "pass-" + i + "-word";
                string text = "it is " + secret + ", password: " + secret;
                string redacted = vault.RedactString(text);
                Assert.DoesNotContain(secret, redacted);
                Assert.Equal(text, vault.RestoreString(redacted));
            });
            Assert.Equal(400, vault.Count);
        }

        [Fact]
        public void WireOptionsRoundTrip()
        {
            RedactOptions options = RedactOptions.FromJson("{\"enable\":[\"phone\"],\"mode\":\"label\",\"redactKeys\":[\"a\"],"
                + "\"terms\":{\"Atlas\":\"[P]\",\"Orion\":\"[Q]\"},\"minConfidence\":0.5,\"limits\":{\"maxFindings\":10}}");
            Assert.Equal(Mode.Label, options.Mode);
            Assert.Equal(10, options.MaxFindings);
            Assert.Equal(new[] { "Atlas", "Orion" }, options.Terms.Select(t => t.Text));
            Assert.Equal(options.ToJson(), RedactOptions.FromJson(options.ToJson()).ToJson());
            Assert.Throws<ArgumentException>(() => RedactOptions.FromJson("{\"nope\":1}"));
            Assert.Throws<ArgumentException>(() => RedactOptions.FromJson("{\"only\":\"email\"}"));
            Assert.Throws<ArgumentException>(() => RedactOptions.FromJson("{\"mode\":\"shout\"}"));
        }

        [Fact]
        public void PolicySnapshotsItsOptions()
        {
            var options = new RedactOptions { Mode = Mode.Label };
            Policy policy = Policy.Compile(options);
            options.Mode = Mode.Mask;
            options.Terms.Add("Atlas");
            Assert.Equal("[REDACTED:email] Atlas", policy.RedactString("ada@example.com Atlas"));
        }

        [Fact]
        public void PackLoadingIsStrict()
        {
            Assert.Throws<PackException>(() => MakePack(MakeDetector("(?=a)b")));
            Assert.Throws<PackException>(() => MakePack(MakeDetector("\\d+")));
            Assert.Throws<PackException>(() => MakePack(MakeDetector("a*")));
            Assert.Throws<PackException>(() => MakePack(MakeDetector("^a")));
            Assert.Throws<PackException>(() => MakePack(MakeDetector("[a")));
            Assert.Throws<PackException>(() => MakePack(MakeDetector("(a")));
            Assert.Throws<PackException>(() => MakePack(
                "{\"id\":\"t\",\"label\":\"T\",\"why\":\"w\",\"pattern\":\"a\",\"validators\":[{\"name\":\"nope\"}],"
                + "\"mask\":{\"type\":\"fixed\"},\"default\":true,\"risk\":\"high\",\"confidence\":0.9}"));
            Assert.Throws<PackException>(() => Pack.Load("{\"spec\":\"FRS-2\",\"detectors\":[]}"));
            Assert.Throws<PackException>(() => Pack.Load("not json"));
            Assert.Equal(148, Pack.Core.Detectors.Count);
            Assert.NotNull(Pack.Core.GetDetector("email"));
            Assert.NotNull(Pack.Core.Model);
        }

        [Fact]
        public void KeywordsCoverTheSupportedLanguages()
        {
            Assert.True(Keywords.IsSensitiveKeyName("API-KEY"));
            Assert.True(Keywords.IsSensitiveKeyName("ΚΩΔΙΚΌΣ"));
            Assert.True(Keywords.IsSensitiveKeyName("ŞİFRE"));
            Assert.False(Keywords.IsSensitiveKeyName("username"));
            Assert.Equal(Keywords.SecretKeywords.OrderBy(k => k, StringComparer.Ordinal), Keywords.SecretKeywords);
        }

        [Fact]
        public void KeyedTransformsMatchTheOtherEngines()
        {
            // Lone surrogates are encoded as U+FFFD, as JavaScript's TextEncoder does.
            Assert.Equal(Transforms.HmacFingerprint("k", "�", 8), Transforms.HmacFingerprint("k", "\uD800", 8));
            Assert.Equal(16, Transforms.DeriveBytes("k", "ctx", 16).Length);
            Assert.Equal(70, Transforms.DeriveBytes("k", "ctx", 70).Length);
            string card = Transforms.Surrogate("4242 4242 4242 4242", "credit_card", "k");
            Assert.True(Checksums.Luhn(card, 12, 19), card);
            Assert.Matches("^user_[0-9a-f]{12}@example.invalid$", Transforms.Surrogate("ada@example.com", "email", "k"));
            Assert.Throws<FlareRedactException>(() => Transforms.Pseudonymize("x", ""));
        }
    }
}
