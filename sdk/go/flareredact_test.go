package flareredact

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustCompile(t *testing.T, options Options) *Policy {
	t.Helper()
	policy, err := Compile(options)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return policy
}

func mustRedact(t *testing.T, policy *Policy, text string) string {
	t.Helper()
	out, err := policy.RedactString(text)
	if err != nil {
		t.Fatalf("RedactString: %v", err)
	}
	return out
}

func TestRedactString(t *testing.T) {
	policy := mustCompile(t, Options{})
	cases := []struct{ in, want string }{
		{"contact ada@example.com", "contact a***@***"},
		{"AKIAIOSFODNN7EXAMPLE", "AKIA***"},
		{"nothing sensitive here", "nothing sensitive here"},
		{"password=hunter2000", "password=***"},
		{"card 4111 1111 1111 1111", "card **** **** **** 1111"},
	}
	for _, testCase := range cases {
		if got := mustRedact(t, policy, testCase.in); got != testCase.want {
			t.Errorf("RedactString(%q) = %q, want %q", testCase.in, got, testCase.want)
		}
	}
}

func TestRedactStructured(t *testing.T) {
	policy := mustCompile(t, Options{})
	input := map[string]any{
		"password": "hunter2",
		"count":    7,
		"user":     map[string]any{"email": "ada@example.com"},
		"list":     []any{"grace@example.org", true, nil},
	}
	redacted, err := policy.Redact(input)
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	out := redacted.(map[string]any)
	if out["password"] != "***" {
		t.Errorf("sensitive key not redacted: %v", out["password"])
	}
	if out["count"] != 7 {
		t.Errorf("scalars must survive unchanged, got %v", out["count"])
	}
	if got := out["user"].(map[string]any)["email"]; got != "a***@***" {
		t.Errorf("nested email = %v", got)
	}
	if got := out["list"].([]any)[0]; got != "g***@***" {
		t.Errorf("list email = %v", got)
	}
	if input["password"] != "hunter2" {
		t.Error("Redact must not mutate its input")
	}
}

func TestRedactJSON(t *testing.T) {
	policy := mustCompile(t, Options{})
	out, err := policy.RedactJSON([]byte(`{"email":"ada@example.com","n":1}`))
	if err != nil {
		t.Fatalf("RedactJSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if parsed["email"] != "a***@***" {
		t.Errorf("email = %v", parsed["email"])
	}
}

func TestModes(t *testing.T) {
	label := mustCompile(t, Options{Mode: ModeLabel})
	if got := mustRedact(t, label, "ada@example.com"); got != "[REDACTED:email]" {
		t.Errorf("label mode = %q", got)
	}

	hashed := mustCompile(t, Options{Mode: ModeHash, TransformSecret: "k"})
	first := mustRedact(t, hashed, "ada@example.com")
	second := mustRedact(t, hashed, "ada@example.com")
	if first != second {
		t.Error("hash mode must be deterministic")
	}
	if !strings.HasPrefix(first, "email_") {
		t.Errorf("hash mode = %q", first)
	}

	if _, err := Compile(Options{Mode: ModeHash}); !errors.Is(err, ErrMissingSecret) {
		t.Errorf("keyed mode without a secret must fail, got %v", err)
	}
	if _, err := Compile(Options{Mode: "encrypt"}); err == nil {
		t.Error("an unknown mode must be rejected")
	}
}

func TestSurrogateCardStaysValid(t *testing.T) {
	policy := mustCompile(t, Options{Mode: ModeSurrogate, TransformSecret: "k"})
	got := mustRedact(t, policy, "4111 1111 1111 1111")
	if got == "4111 1111 1111 1111" {
		t.Fatal("the card was not replaced")
	}
	if !Luhn(got, 13, 19) {
		t.Errorf("surrogate card %q does not pass Luhn", got)
	}
}

func TestSelectionAndTerms(t *testing.T) {
	only := mustCompile(t, Options{Only: []string{"email"}})
	if got := mustRedact(t, only, "ada@example.com AKIAIOSFODNN7EXAMPLE"); got != "a***@*** AKIAIOSFODNN7EXAMPLE" {
		t.Errorf("only = %q", got)
	}

	terms := mustCompile(t, Options{Terms: []Term{{Term: "Bluebird", Replace: "[PROJECT]"}}})
	if got := mustRedact(t, terms, "Bluebirds follow Bluebird"); got != "Bluebirds follow [PROJECT]" {
		t.Errorf("terms = %q", got)
	}
}

func TestLimitsFailClosed(t *testing.T) {
	policy := mustCompile(t, Options{MaxInputLength: 8})
	if _, err := policy.RedactString(strings.Repeat("x", 64)); err == nil {
		t.Fatal("oversized input must be an error")
	} else {
		var limit *LimitError
		if !errors.As(err, &limit) {
			t.Errorf("want *LimitError, got %T", err)
		}
	}
}

func TestInputLimitCountsUTF16Units(t *testing.T) {
	// 6 characters, 8 UTF-16 code units, 16 UTF-8 bytes: the limit is in UTF-16
	// units in every engine (SPEC §12).
	text := "üüüü\U0001F600\U0001F600"
	if _, err := mustCompile(t, Options{MaxInputLength: 8}).RedactString(text); err != nil {
		t.Errorf("8 units within a limit of 8: %v", err)
	}
	if _, err := mustCompile(t, Options{MaxInputLength: 7}).RedactString(text); err == nil {
		t.Error("8 units past a limit of 7 must fail closed")
	}
}

func TestExpandDottedI(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"api", "ap[iI\U00000130\U00000131]"},
		{`\x49d`, "[iI\U00000130\U00000131]d"},
		{"[a-z]", "[a-ziI\U00000130\U00000131]"},
		{"[a-z-]", "[a-ziI\U00000130\U00000131-]"},
		{"[^a-h]", "[^a-h]"},
		{"{{ANY}}i", "{{ANY}}[iI\U00000130\U00000131]"},
		{"[abc", "[abc"},
	} {
		if got := expandDottedI(tc.in); got != tc.want {
			t.Errorf("expandDottedI(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	for in, want := range map[string]string{"APİ_KEY": "api_key", "ΚΩΔΙΚΟΣ": "κωδικοσ", "ſecret": "secret"} {
		if got := normalizeKeyName(in); got != want {
			t.Errorf("normalizeKeyName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScanReportsLocations(t *testing.T) {
	policy := mustCompile(t, Options{})
	findings, err := policy.Scan(map[string]any{"note": "line one\nwrite to ada@example.com"})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d", len(findings))
	}
	finding := findings[0]
	if finding.Path != "note" || finding.Line != 2 || finding.Column != 10 {
		t.Errorf("location = %s %d:%d", finding.Path, finding.Line, finding.Column)
	}
	if finding.Value != "" {
		t.Error("findings must not carry values unless IncludeValues is set")
	}
}

func TestSummarise(t *testing.T) {
	policy := mustCompile(t, Options{})
	summary, err := policy.Summarise("ada@example.com AKIAIOSFODNN7EXAMPLE")
	if err != nil {
		t.Fatalf("Summarise: %v", err)
	}
	if summary.Total != 2 || summary.ByDetector["email"] != 1 || summary.ByRisk["critical"] != 1 {
		t.Errorf("summary = %+v", summary)
	}
}

func TestVaultRoundTrip(t *testing.T) {
	vault, err := NewVault(Options{}, VaultOptions{Style: PlaceholderReadable})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	redacted, err := vault.RedactString("mail ada@example.com and ada@example.com")
	if err != nil {
		t.Fatalf("RedactString: %v", err)
	}
	if redacted != "mail [EMAIL_1] and [EMAIL_1]" {
		t.Errorf("redacted = %q", redacted)
	}
	if got := vault.RestoreString(redacted); got != "mail ada@example.com and ada@example.com" {
		t.Errorf("restored = %q", got)
	}
	if vault.Size() != 1 {
		t.Errorf("size = %d, want 1", vault.Size())
	}
}

func TestOpaquePlaceholdersAreUnpredictable(t *testing.T) {
	first, _ := NewVault(Options{}, VaultOptions{})
	second, _ := NewVault(Options{}, VaultOptions{})
	a, _ := first.RedactString("ada@example.com")
	b, _ := second.RedactString("ada@example.com")
	if a == b {
		t.Error("opaque placeholders must not repeat across vaults")
	}
	if !strings.HasPrefix(a, "[FR_EMAIL_") {
		t.Errorf("placeholder = %q", a)
	}
}

func TestStreamRestorerAcrossChunks(t *testing.T) {
	vault, _ := NewVault(Options{}, VaultOptions{Style: PlaceholderReadable})
	if _, err := vault.RedactString("ada@example.com"); err != nil {
		t.Fatalf("RedactString: %v", err)
	}
	restorer := vault.Stream()
	out := restorer.Push("reply to [EMA")
	out += restorer.Push("IL_1] soon")
	out += restorer.Flush()
	if out != "reply to ada@example.com soon" {
		t.Errorf("streamed restore = %q", out)
	}
}

func redactText(t *testing.T, vault *Vault, text string) string {
	t.Helper()
	out, err := vault.RedactString(text)
	if err != nil {
		t.Fatalf("RedactString: %v", err)
	}
	return out
}

func storeSecrets(t *testing.T, vault *Vault, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if _, err := vault.Redact(map[string]any{"password": secret}); err != nil {
			t.Fatalf("Redact: %v", err)
		}
	}
}

func TestVaultHidesKnownValues(t *testing.T) {
	vault := readableVault(t, Options{})
	redactText(t, vault, "my password: hunter2xyz")
	if got := redactText(t, vault, "I set it to hunter2xyz."); got != "I set it to [GENERIC_ASSIGNMENT_1]." {
		t.Errorf("later call = %q", got)
	}

	// Found later in the same input: in one text, and in a structure.
	vault = readableVault(t, Options{})
	text := "is Tr0ub4dor-9 still valid? password: Tr0ub4dor-9"
	redacted := redactText(t, vault, text)
	if redacted != "is [GENERIC_ASSIGNMENT_1] still valid? password: [GENERIC_ASSIGNMENT_1]" {
		t.Errorf("same text = %q", redacted)
	}
	if got := vault.RestoreString(redacted); got != text {
		t.Errorf("restored = %q", got)
	}
	vault = readableVault(t, Options{})
	out, err := vault.Redact(map[string]any{
		"notes":    []string{"login with blue-horse-42"},
		"headers":  map[string]string{"x-note": "blue-horse-42"},
		"password": "blue-horse-42",
	})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	want := `{"headers":{"x-note":"[SENSITIVE_KEY_1]"},"notes":["login with [SENSITIVE_KEY_1]"],"password":"[SENSITIVE_KEY_1]"}`
	if got := mustJSON(t, out); got != want {
		t.Errorf("structure = %s", got)
	}
}

func TestKnownValueEdges(t *testing.T) {
	const kept = "[SENSITIVE_KEY_1]"
	for _, c := range []struct{ secret, text, want string }{
		{"hunter2xyz", "xhunter2xyz hunter2xyz_ 1hunter2xyz", "xhunter2xyz hunter2xyz_ 1hunter2xyz"},
		{"hunter2xyz", "éhunter2xyz hunter2xyz로 设为hunter2xyz了", "é" + kept + " " + kept + "로 设为" + kept + "了"},
		{"hunter2xyz", "hunter2xyz\u0301 𝐀hunter2xyz hunter2xyz𝟙", kept + "\u0301 𝐀" + kept + " " + kept + "𝟙"},
		{"hunter2xyz", "😀hunter2xyz😀 «hunter2xyz»", "😀" + kept + "😀 «" + kept + "»"},
		{"😀😀😀😀😀😀", "a😀😀😀😀😀😀b 😀😀😀😀😀", "a" + kept + "b 😀😀😀😀😀"},
		{"пароль", "пароль", "пароль"},
		{"пароль1", "пароль1", kept},
		{"hunter2xyz", `{"m":"a:\nhunter2xyz\\nhunter2xyz"}`, `{"m":"a:\n` + kept + `\\nhunter2xyz"}`},
		{"nhunter2xyz", `{"m":"a:\nhunter2xyz"}`, `{"m":"a:\nhunter2xyz"}`},
		{"nhunter2xyz", `DOMAIN\nhunter2xyz`, `DOMAIN\` + kept},
		{"48291377", `{"n":48291377,"f":[0.48291377],"s":"\"48291377"}`, `{"n":48291377,"f":[0.48291377],"s":"\"` + kept + `"}`},
	} {
		vault := readableVault(t, Options{})
		storeSecrets(t, vault, c.secret)
		if got := redactText(t, vault, c.text); got != c.want {
			t.Errorf("%q in %q = %q, want %q", c.secret, c.text, got, c.want)
		}
	}
}

func TestLongestKnownValueWinsInAnyOrder(t *testing.T) {
	secrets := []string{"-blue-horse", "-blue-horse-4", "-blue-horse-42x", "-blue-house", "-blue-"}
	for shift := range secrets {
		vault := readableVault(t, Options{})
		order := append(append([]string{}, secrets[shift:]...), secrets[:shift]...)
		storeSecrets(t, vault, order...)
		name := func(secret string) string {
			for i, own := range order {
				if own == secret {
					return fmt.Sprintf("[SENSITIVE_KEY_%d]", i+1)
				}
			}
			return secret
		}
		// The two longer values do not end at a word boundary in the first one.
		want := name("-blue-horse") + "-42 " + name("-blue-horse-42x") + " " + name("-blue-") + "hose"
		if got := redactText(t, vault, "-blue-horse-42 -blue-horse-42x -blue-hose"); got != want {
			t.Errorf("order %q = %q, want %q", order, got, want)
		}
	}
}

func TestKnownValueLengthLimit(t *testing.T) {
	for _, char := range []string{"a", "é", "😀"} {
		vault := readableVault(t, Options{})
		longest, tooLong := strings.Repeat(char, 8191)+"1", strings.Repeat(char, 8192)+"2"
		storeSecrets(t, vault, longest, tooLong)
		if got := redactText(t, vault, "- "+longest+" -"); got != "- [SENSITIVE_KEY_1] -" {
			t.Errorf("8192 of %s were not hidden", char)
		}
		if got := redactText(t, vault, "- "+tooLong+" -"); got != "- "+tooLong+" -" {
			t.Errorf("8193 of %s were searched for", char)
		}
	}
}

func TestVaultLeavesItsPlaceholdersAlone(t *testing.T) {
	vault := readableVault(t, Options{})
	text := "my password: hunter2xyz"
	once := redactText(t, vault, text)
	if twice := redactText(t, vault, once); twice != once {
		t.Errorf("second pass = %q, want %q", twice, once)
	}
	out, err := vault.Redact(map[string]any{"password": "[GENERIC_ASSIGNMENT_1]"})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	if got := vault.Restore(out).(map[string]any)["password"]; got != "hunter2xyz" {
		t.Errorf("restored = %q", got)
	}
	if got := vault.RestoreString(once); got != text || vault.Size() != 1 {
		t.Errorf("restored = %q with %d entries", got, vault.Size())
	}
}

// A placeholder inside a captured value stays, also when it was minted earlier in
// the same input, and only the text around it is stored.
func TestPlaceholdersInsideANewValue(t *testing.T) {
	vault := readableVault(t, Options{})
	out := redactText(t, vault, "password: hunter2xyz\npassword: [GENERIC_ASSIGNMENT_1]-x9")
	if want := "password: [GENERIC_ASSIGNMENT_1]\npassword: [GENERIC_ASSIGNMENT_1][GENERIC_ASSIGNMENT_2]"; out != want {
		t.Errorf("redacted = %q, want %q", out, want)
	}
	if got := vault.RestoreString(out); got != "password: hunter2xyz\npassword: hunter2xyz-x9" {
		t.Errorf("restored = %q", got)
	}

	// The value is split before its parts are stored: the second part reads like
	// the placeholder that the first one gets.
	vault = readableVault(t, Options{})
	storeSecrets(t, vault, "hunter2xyz")
	redacted, err := vault.Redact(map[string]any{"password": "é[SENSITIVE_KEY_1]y[SENSITIVE_KEY_2]z[SENSITIVE_KEY_1]"})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	if got := redacted.(map[string]any)["password"]; got != "[SENSITIVE_KEY_2][SENSITIVE_KEY_1][SENSITIVE_KEY_3][SENSITIVE_KEY_1]" {
		t.Errorf("redacted = %q", got)
	}
	if got := vault.Restore(redacted).(map[string]any)["password"]; got != "éhunter2xyzy[SENSITIVE_KEY_2]zhunter2xyz" {
		t.Errorf("restored = %q", got)
	}
}

func TestFixedWordsStay(t *testing.T) {
	vault := readableVault(t, Options{})
	storeSecrets(t, vault, "assistant")
	got, err := vault.Redact([]any{
		map[string]any{"role": "assistant", "Role": "assistant", "type": []any{"assistant"}, "status": "an assistant"},
		map[string]string{"tool_choice": "assistant", "truncation": "assistant", "name": "assistant"},
	})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	const kept = "[SENSITIVE_KEY_1]"
	want := []any{
		map[string]any{"role": "assistant", "Role": kept, "type": []any{kept}, "status": "an " + kept},
		map[string]string{"tool_choice": "assistant", "truncation": "assistant", "name": kept},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("redacted = %v, want %v", got, want)
	}
}

// The scan alone, because the detectors take most of the time of a redact call.
func TestManyKnownValuesStayFast(t *testing.T) {
	vault := readableVault(t, Options{})
	for i := 0; i < 5000; i++ {
		storeSecrets(t, vault, fmt.Sprintf("customer-%06d", i))
	}
	line := "customer-004999 met customer-x99999 "
	text := strings.Repeat(line, 1<<20/len(line))
	start := time.Now()
	out := vault.hideKnownLocked(text)
	elapsed := time.Since(start)
	if want := strings.Repeat("[SENSITIVE_KEY_5000] met customer-x99999 ", 1<<20/len(line)); out != want {
		t.Error("a stored value was not hidden")
	}
	t.Logf("5,000 values over 1 MB: %v", elapsed)
	if elapsed > 5*time.Second {
		t.Errorf("5,000 values over 1 MB took %v", elapsed)
	}
}

// An original can read like a placeholder that is minted later. From then on the
// text is the placeholder.
func TestOriginalThatReadsLikeAPlaceholder(t *testing.T) {
	vault := readableVault(t, Options{})
	storeSecrets(t, vault, "[SENSITIVE_KEY_2]")
	if got := redactText(t, vault, "see [SENSITIVE_KEY_2] now"); got != "see [SENSITIVE_KEY_1] now" {
		t.Errorf("before = %q", got)
	}
	storeSecrets(t, vault, "other-value")
	if got := redactText(t, vault, "see [SENSITIVE_KEY_2] now"); got != "see [SENSITIVE_KEY_2] now" {
		t.Errorf("after = %q", got)
	}
}

// Each value is a start of the next, and none of them may be cut out of the text.
func TestNestedKnownValuesStayFast(t *testing.T) {
	vault := readableVault(t, Options{})
	for i := 0; i < 1000; i++ {
		storeSecrets(t, vault, strings.Repeat("1", 7+i))
	}
	text := strings.Repeat("1", 1<<19)
	start := time.Now()
	if vault.hideKnownLocked(text) != text {
		t.Error("a value was cut out of a longer number")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("1,000 nested values over 512 KB took %v", elapsed)
	}
}

// Every value of the second call is a start of all those of the first.
func TestStoringNestedValuesStaysFast(t *testing.T) {
	vault := readableVault(t, Options{})
	start := time.Now()
	for _, shortest := range []int{1004, 4} {
		secrets := make([]any, 1000)
		for i := range secrets {
			secrets[i] = strings.Repeat("a!", shortest+i)
		}
		if _, err := vault.Redact(map[string]any{"password": secrets}); err != nil {
			t.Fatalf("Redact: %v", err)
		}
	}
	elapsed := time.Since(start)
	t.Logf("two calls with 1,000 nested values: %v", elapsed)
	if elapsed > 5*time.Second {
		t.Errorf("two calls with 1,000 nested values took %v", elapsed)
	}
	if got := redactText(t, vault, strings.Repeat("a!", 1500)); got != "[SENSITIVE_KEY_497]" {
		t.Errorf("redacted = %q", got)
	}
}

func TestVaultHidesKnownValuesConcurrently(t *testing.T) {
	vault := readableVault(t, Options{})
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Add(1)
		go func(worker int) {
			defer group.Done()
			for i := 0; i < 50; i++ {
				secret := fmt.Sprintf("pass-%d-word-%d", worker, i)
				text := "it is " + secret + ", password: " + secret
				out, err := vault.RedactString(text)
				if err != nil || strings.Contains(out, secret) || vault.RestoreString(out) != text {
					t.Errorf("%q became %q (%v)", text, out, err)
				}
			}
		}(worker)
	}
	group.Wait()
	if vault.Size() != 400 {
		t.Errorf("size = %d, want 400", vault.Size())
	}
}

func TestSlogHandlerRedactsRecords(t *testing.T) {
	var buffer bytes.Buffer
	policy := mustCompile(t, Options{})
	logger := slog.New(NewSlogHandler(slog.NewJSONHandler(&buffer, nil), policy))

	logger.Info("charge failed for ada@example.com", "password", "hunter2", "ok", true)

	line := buffer.String()
	if strings.Contains(line, "ada@example.com") || strings.Contains(line, "hunter2") {
		t.Errorf("sensitive data reached the log: %s", line)
	}
	if !strings.Contains(line, "a***@***") || !strings.Contains(line, `"ok":true`) {
		t.Errorf("log line lost information: %s", line)
	}
}

type slogConfig struct {
	Name     string
	Password string
	DSN      string
	ID       int64
}

type slogToken string

type slogNilStringer struct{ label string }

func (s *slogNilStringer) String() string { return s.label }

type slogValuer struct{ dsn string }

func (v slogValuer) LogValue() slog.Value { return slog.AnyValue(slogConfig{Name: "valuer", DSN: v.dsn}) }

// Values slog carries as KindAny used to reach the inner handler unredacted,
// because Policy.Redact returns types it does not know unchanged.
func TestSlogHandlerRedactsErrorsStructsAndTypedValues(t *testing.T) {
	const dsn = "postgres://admin:s3cr3tPassw0rd@db.internal:5432/app"
	parsed, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dbErr := errors.New("db down: " + dsn)
	secrets := []string{"s3cr3tPassw0rd", "hunter2", "ada@example.com", "AKIAIOSFODNN7EXAMPLE"}

	handlers := map[string]func(io.Writer) slog.Handler{
		"json": func(w io.Writer) slog.Handler { return slog.NewJSONHandler(w, nil) },
		"text": func(w io.Writer) slog.Handler { return slog.NewTextHandler(w, nil) },
	}
	for name, newHandler := range handlers {
		t.Run(name, func(t *testing.T) {
			var buffer bytes.Buffer
			logger := slog.New(NewSlogHandler(newHandler(&buffer), mustCompile(t, Options{})))

			logger.Error("query failed",
				"err", dbErr,
				"wrapped", fmt.Errorf("connect: %w", dbErr),
				"config", slogConfig{Name: "api", Password: "hunter2", DSN: dsn, ID: 9007199254740993},
				"configPtr", &slogConfig{Name: "ptr", Password: "hunter2"},
				"rows", []map[string]any{{"email": "ada@example.com"}},
				"url", parsed,
				"raw", []byte("key AKIAIOSFODNN7EXAMPLE"),
				"token", slogToken("AKIAIOSFODNN7EXAMPLE"),
				"password", errors.New("hunter2"),
				"nilStringer", (*slogNilStringer)(nil),
				"valuer", slogValuer{dsn: dsn},
				slog.Group("db", "err", dbErr),
			)
			logger.With("bound", dbErr).Info("child logger")

			out := buffer.String()
			for _, secret := range secrets {
				if strings.Contains(out, secret) {
					t.Errorf("%q reached the %s log:\n%s", secret, name, out)
				}
			}
			for _, kept := range []string{"api", "ptr", "valuer", "9007199254740993", "AKIA***", "db.internal", "<nil>", "child logger"} {
				if !strings.Contains(out, kept) {
					t.Errorf("the %s log lost %q:\n%s", name, kept, out)
				}
			}
		})
	}
}

func TestTransportRedactsOnlyNamedHosts(t *testing.T) {
	var received string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	policy := mustCompile(t, Options{})
	client := &http.Client{Transport: &Transport{Policy: policy, Hosts: []string{"127.0.0.1"}}}

	response, err := client.Post(upstream.URL, "application/json", strings.NewReader(`{"email":"ada@example.com"}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	response.Body.Close()
	if strings.Contains(received, "ada@example.com") {
		t.Errorf("the address reached the upstream: %s", received)
	}

	other := &http.Client{Transport: &Transport{Policy: policy, Hosts: []string{"example.invalid"}}}
	response, err = other.Post(upstream.URL, "application/json", strings.NewReader(`{"email":"ada@example.com"}`))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	response.Body.Close()
	if !strings.Contains(received, "ada@example.com") {
		t.Errorf("an unlisted host must pass through untouched: %s", received)
	}
}

func TestGatewayClient(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"ERR_UNAUTHORIZED","message":"nope"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"output":"a***@***"}`))
	}))
	defer server.Close()

	client := NewClient(server.URL, ClientOptions{Token: "s3cret"})
	out, err := client.Redact(context.Background(), "ada@example.com", Options{Enable: []string{"pii"}})
	if err != nil {
		t.Fatalf("Redact: %v", err)
	}
	if out != "a***@***" {
		t.Errorf("output = %v", out)
	}

	anonymous := NewClient(server.URL, ClientOptions{})
	if _, err := anonymous.Redact(context.Background(), "x", Options{}); err == nil {
		t.Fatal("an unauthenticated call must fail")
	} else {
		var gatewayErr *GatewayError
		if !errors.As(err, &gatewayErr) || gatewayErr.Status != http.StatusUnauthorized {
			t.Errorf("want a 401 GatewayError, got %v", err)
		}
	}
}

func TestGatewayAgentFlowClient(t *testing.T) {
	var calls []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/flows":
			_, _ = w.Write([]byte(`{"id":"flow123"}`))
		case "POST /v1/flows/flow123/protect":
			_, _ = w.Write([]byte(`{"output":{"value":"[FR_FLOW_token]"}}`))
		case "POST /v1/flows/flow123/inspect":
			_, _ = w.Write([]byte(`{"decision":{"allowed":true,"occurrences":1}}`))
		case "POST /v1/flows/flow123/authorize":
			_, _ = w.Write([]byte(`{"output":{"args":{"connectionString":"db-secret"}}}`))
		case "POST /v1/flows/flow123/restore":
			_, _ = w.Write([]byte(`{"output":"db-secret"}`))
		case "GET /v1/flows/flow123/snapshot":
			_, _ = w.Write([]byte(`{"liveMappings":1,"events":[]}`))
		case "DELETE /v1/flows/flow123":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	ctx := context.Background()
	flow, err := NewClient(server.URL, ClientOptions{}).OpenAgentFlow(ctx)
	if err != nil {
		t.Fatalf("OpenAgentFlow: %v", err)
	}
	if flow.ID != "flow123" {
		t.Fatalf("flow ID = %q", flow.ID)
	}
	protected, err := flow.ProtectForModel(ctx, "config", map[string]any{"value": "db-secret"})
	if err != nil {
		t.Fatalf("ProtectForModel: %v", err)
	}
	if protected.(map[string]any)["value"] != "[FR_FLOW_token]" {
		t.Errorf("protected = %#v", protected)
	}
	decision, err := flow.InspectForSink(ctx, "postgres.execute", protected)
	if err != nil || decision["allowed"] != true {
		t.Fatalf("InspectForSink = %#v, %v", decision, err)
	}
	authorized, err := flow.AuthorizeForSink(ctx, "postgres.execute", protected)
	if err != nil {
		t.Fatalf("AuthorizeForSink: %v", err)
	}
	args := authorized.(map[string]any)["args"].(map[string]any)
	if args["connectionString"] != "db-secret" {
		t.Errorf("authorized = %#v", authorized)
	}
	restored, err := flow.RestoreForApp(ctx, "[FR_FLOW_token]")
	if err != nil || restored != "db-secret" {
		t.Fatalf("RestoreForApp = %#v, %v", restored, err)
	}
	snapshot, err := flow.Snapshot(ctx)
	if err != nil || snapshot["liveMappings"] != float64(1) {
		t.Fatalf("Snapshot = %#v, %v", snapshot, err)
	}
	if err := flow.Close(ctx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if len(calls) != 7 {
		t.Fatalf("calls = %#v", calls)
	}
}

func TestGatewayAgentFlowDenialCarriesSafeDecision(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":"ERR_AGENT_FLOW_BLOCKED","message":"blocked","decision":{"allowed":false,"violations":[{"reason":"capability_denied"}]}}`))
	}))
	defer server.Close()

	flow := &RemoteAgentFlow{client: NewClient(server.URL, ClientOptions{}), ID: "flow123"}
	_, err := flow.AuthorizeForSink(context.Background(), "http.fetch", map[string]any{"url": "opaque"})
	var gatewayErr *GatewayError
	if !errors.As(err, &gatewayErr) {
		t.Fatalf("want GatewayError, got %v", err)
	}
	if gatewayErr.Status != http.StatusForbidden || !bytes.Contains(gatewayErr.Details, []byte("capability_denied")) {
		t.Fatalf("GatewayError = %#v", gatewayErr)
	}
}

func TestPackDotExcludesJavaScriptLineTerminators(t *testing.T) {
	// RE2's '.' excludes only \n; the spec's '.' is JavaScript's.
	const template = `{"spec":"FRS-1","id":"t","version":"1","detectors":[` +
		`{"id":"a","label":"A","why":"w.","pattern":%q,"mask":{"type":"fixed","text":"[T]"},` +
		`"default":true,"risk":"low","confidence":0.5}]}`
	cases := []struct{ pattern, input, want string }{
		{`k.y[0-9]+`, "k\ry1 k\u2028y2 k\u2029y3 k\ny4 k\u0085y5 k.y6 k[y7", "k\ry1 k\u2028y2 k\u2029y3 k\ny4 [T] [T] [T]"},
		{`k[.]y[0-9]`, "k.y1 kxy2", "[T] kxy2"},
		{`k\.y[0-9]`, "k.y1 kxy2", "[T] kxy2"},
	}
	for _, c := range cases {
		pack, err := LoadPack([]byte(fmt.Sprintf(template, c.pattern)))
		if err != nil {
			t.Fatalf("pattern %q: %v", c.pattern, err)
		}
		got, err := Compile(Options{Pack: pack})
		if err != nil {
			t.Fatal(err)
		}
		if out, err := got.RedactString(c.input); err != nil || out != c.want {
			t.Errorf("pattern %q: got %q, %v; want %q", c.pattern, out, err, c.want)
		}
	}
}

func TestPackRejectsNonPortablePatterns(t *testing.T) {
	// A construct whose meaning differs between engines must not load at all.
	// Loading it and quietly skipping the check is how a redactor leaks.
	const template = `{"spec":"FRS-1","id":"t","version":"1","detectors":[` +
		`{"id":"a","label":"A","why":"w.","pattern":%q,"mask":{"type":"fixed","text":"*"},` +
		`"default":true,"risk":"low","confidence":0.5}]}`
	for _, pattern := range []string{`TICKET-(?!0)[0-9]{4}`, `\bTICKET-[0-9]{4}`, `TICKET-\d+`, `^TICKET-[0-9]{4}`, `[0-9]*`} {
		if _, err := LoadPack([]byte(fmt.Sprintf(template, pattern))); err == nil {
			t.Errorf("pattern %q should not load", pattern)
		}
	}
	if _, err := LoadPack([]byte(`{"spec":"FRS-2","id":"t","version":"1","detectors":[]}`)); err == nil {
		t.Error("an unknown spec revision should not load")
	}
}
