package flareredact

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// Reversible redaction.
//
// Masking is one-way, which is right for logs and wrong for a model call. A
// vault swaps each secret for a stable placeholder and remembers the mapping,
// so you can send the redacted text to a model and put the originals back into
// its answer. The model never sees the data; your user still gets the right
// reply.
//
// Placeholders are opaque by default — random, not numbered — so the text that
// leaves your process does not also disclose how many distinct people or
// secrets the conversation involves.

// PlaceholderStyle selects the shape of minted placeholders.
type PlaceholderStyle string

const (
	// PlaceholderOpaque mints [FR_EMAIL_<random hex>]. Use this in production.
	PlaceholderOpaque PlaceholderStyle = "opaque"
	// PlaceholderReadable mints [EMAIL_1]. Predictable, so local debugging only.
	PlaceholderReadable PlaceholderStyle = "readable"
)

// VaultOptions configures placeholder minting.
type VaultOptions struct {
	Style PlaceholderStyle
	// Placeholder overrides Style entirely. It must never return the same token
	// for two different values.
	Placeholder func(detectorID string, index int) string
}

// Vault is a reversible redactor. The same value always maps to the same
// placeholder within one vault, so references survive a round trip: "email the
// address in message 1" still resolves after redaction.
//
// A value the vault holds is also hidden where no detector would recognise it:
// after "password: hunter2xyz", a later "I set it to hunter2xyz" is covered as
// well. That takes an exact match of 8 characters or more, or of 6 or 7 that are
// not all letters. Numbers and member names stay as they are.
type Vault struct {
	policy *Policy
	format func(detectorID string, index int) string

	mu            sync.Mutex
	byValue       map[string]string
	byPlaceholder map[string]string
	order         []string
	counts        map[string]int
	known         knownValues
	sizes         placeholderSizes
}

// fixedWords are members in which the APIs of model providers read a fixed word.
// A password that is such a word ("assistant", "required") must not replace it, or
// the provider rejects the request (SPEC section 11).
var fixedWords = map[string]bool{"role": true, "type": true, "status": true, "tool_choice": true, "truncation": true}

func opaquePlaceholder(detectorID string, _ int) string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failing means the platform has no entropy source; a
		// predictable placeholder would be worse than a loud failure.
		panic(fmt.Errorf("flareredact: cannot mint an opaque placeholder: %w", err))
	}
	return "[FR_" + strings.ToUpper(detectorID) + "_" + hex.EncodeToString(buf) + "]"
}

func readablePlaceholder(detectorID string, index int) string {
	return "[" + strings.ToUpper(detectorID) + "_" + strconv.Itoa(index) + "]"
}

// NewVault compiles options into a reversible redactor.
func NewVault(options Options, vaultOptions VaultOptions) (*Vault, error) {
	policy, err := Compile(options)
	if err != nil {
		return nil, err
	}
	return NewVaultWithPolicy(policy, vaultOptions), nil
}

// NewVaultWithPolicy reuses an already-compiled policy.
func NewVaultWithPolicy(policy *Policy, vaultOptions VaultOptions) *Vault {
	format := vaultOptions.Placeholder
	if format == nil {
		if vaultOptions.Style == PlaceholderReadable {
			format = readablePlaceholder
		} else {
			format = opaquePlaceholder
		}
	}
	return &Vault{
		policy:        policy,
		format:        format,
		byValue:       map[string]string{},
		byPlaceholder: map[string]string{},
		counts:        map[string]int{},
		known:         newKnownValues(),
		sizes:         placeholderSizes{lengths: map[byte][]int{}},
	}
}

// mint returns what a captured value becomes. Text that went through this vault
// before can hold its placeholders: those stay, and only what stands around them
// is stored. The value is split before anything of it is stored, so a placeholder
// minted here is not taken for text that reads like it.
func (v *Vault) mint(captured, detectorID string) (string, error) {
	parts := v.sizes.split(captured, v.byPlaceholder)
	for i := 0; i < len(parts); i += 2 {
		if parts[i] == "" && len(parts) > 1 {
			continue
		}
		placeholder, err := v.mintPart(parts[i], detectorID)
		if err != nil {
			return "", err
		}
		parts[i] = placeholder
	}
	return strings.Join(parts, ""), nil
}

func (v *Vault) mintPart(value, detectorID string) (string, error) {
	if existing, ok := v.byValue[value]; ok {
		return existing, nil
	}
	v.counts[detectorID]++
	placeholder := v.format(detectorID, v.counts[detectorID])
	if collision, ok := v.byPlaceholder[placeholder]; ok && collision != value {
		return "", fmt.Errorf("flareredact: placeholder generator produced a duplicate token for %s", detectorID)
	}
	v.byValue[value] = placeholder
	v.byPlaceholder[placeholder] = value
	v.order = append(v.order, placeholder)
	v.known.add(placeholder, value)
	v.sizes.add(placeholder)
	return placeholder, nil
}

// RedactString replaces every secret in text with a stable placeholder.
func (v *Vault) RedactString(text string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	out, err := v.redactStringLocked(text)
	if err != nil {
		return "", err
	}
	return v.hideKnownLocked(out), nil
}

// hideKnownLocked replaces the values the vault holds, also those found later in
// the same input. It looks for nothing new.
func (v *Vault) hideKnownLocked(text string) string {
	return v.known.hide(text)
}

func (v *Vault) redactStringLocked(text string) (string, error) {
	var mintErr error
	// A value captured from JSON text is stored decoded, so restoring it into
	// JSON escapes it exactly once and restoring it into prose gives the value.
	jsonText := -1
	out, err := v.policy.rewrite(text, func(h hit) string {
		// Only the secret becomes a placeholder; a key name, scheme or quotes
		// around it stay, so DB_PASSWORD=... keeps its name (SPEC section 11).
		value, prefix, suffix := h.value, "", ""
		if h.detector.keep != nil {
			if p, s, ok := h.detector.keep(h.value); ok {
				prefix, suffix = p, s
				value = h.value[len(p) : len(h.value)-len(s)]
			}
		}
		if jsonText < 0 {
			jsonText = 0
			if IsJSONDocument(text) {
				jsonText = 1
			}
		}
		if jsonText == 1 {
			if decoded, ok := decodeJSONStringContent(value); ok {
				value = decoded
			}
		}
		placeholder, err := v.mint(value, h.detector.ID)
		if err != nil && mintErr == nil {
			mintErr = err
		}
		return prefix + placeholder + suffix
	})
	if mintErr != nil {
		return "", mintErr
	}
	return out, err
}

// Redact replaces every secret reachable from value with a stable placeholder.
func (v *Vault) Redact(value any) (any, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	out, err := v.redactValue(value, 0, false)
	if err != nil {
		return nil, err
	}
	if !v.known.searched {
		return out, nil
	}
	return mapStrings(out, v.hideKnownLocked, v.staysLocked, 0), nil
}

// staysLocked says whether the string directly under a member is a fixed word
// that the known values leave alone.
func (v *Vault) staysLocked(key, text string) bool {
	_, held := v.byValue[text]
	return held && fixedWords[key]
}

// redactValue walks value as Policy.redactValue does, minting a placeholder
// for every string and number under a sensitive key (SPEC §9). A number comes
// back from Restore as its text.
func (v *Vault) redactValue(value any, depth int, hot bool) (any, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	switch typed := value.(type) {
	case nil:
		return nil, nil
	case string:
		return v.redactTextLocked(typed, hot)
	case map[string]any:
		out := make(map[string]any, len(typed))
		for _, key := range sortedKeys(typed) {
			replaced, err := v.redactValue(typed[key], depth+1, hot || v.policy.matchKey(key))
			if err != nil {
				return nil, err
			}
			out[key] = replaced
		}
		return out, nil
	case map[string]string:
		out := make(map[string]string, len(typed))
		for _, key := range sortedKeys(typed) {
			replaced, err := v.redactTextLocked(typed[key], hot || v.policy.matchKey(key))
			if err != nil {
				return nil, err
			}
			out[key] = replaced
		}
		return out, nil
	case []any:
		out := make([]any, len(typed))
		for i, entry := range typed {
			replaced, err := v.redactValue(entry, depth+1, hot)
			if err != nil {
				return nil, err
			}
			out[i] = replaced
		}
		return out, nil
	case []string:
		out := make([]string, len(typed))
		for i, entry := range typed {
			replaced, err := v.redactTextLocked(entry, hot)
			if err != nil {
				return nil, err
			}
			out[i] = replaced
		}
		return out, nil
	default:
		if !hot {
			return value, nil
		}
		if text, ok := sensitiveText(value); ok {
			if v.policy.allow(text) {
				return value, nil
			}
			return v.mint(text, sensitiveKeyDetector.ID)
		}
		if shaped, ok := sensitiveShape(value); ok {
			return v.redactValue(shaped, depth+1, true)
		}
		return value, nil
	}
}

func (v *Vault) redactTextLocked(text string, hot bool) (string, error) {
	if hot && !v.policy.allow(text) {
		return v.mint(text, sensitiveKeyDetector.ID)
	}
	return v.redactStringLocked(text)
}

// Entries returns placeholder → original pairs in the order they were minted.
func (v *Vault) Entries() [][2]string {
	v.mu.Lock()
	defer v.mu.Unlock()
	out := make([][2]string, 0, len(v.order))
	for _, placeholder := range v.order {
		out = append(out, [2]string{placeholder, v.byPlaceholder[placeholder]})
	}
	return out
}

// Size is the number of distinct values masked so far.
func (v *Vault) Size() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.byPlaceholder)
}

// RestoreString puts the originals back into text. When text is a JSON object
// or array, the originals go in JSON-escaped (see BuildJSONAwareRestorer).
func (v *Vault) RestoreString(text string) string {
	return BuildJSONAwareRestorer(v.Entries())(text)
}

// Restore puts the originals back into any supported value. A string that is
// a JSON object or array gets the originals JSON-escaped.
func (v *Vault) Restore(value any) any {
	restore := BuildJSONAwareRestorer(v.Entries())
	return mapStrings(value, restore, nil, 0)
}

// Stream returns a restorer for streamed output, safe across chunk boundaries.
func (v *Vault) Stream() *StreamRestorer {
	return NewStreamRestorer(v.Entries())
}

// StreamJSON returns a stream restorer for text that is JSON, such as tool-call
// arguments (see NewJSONStreamRestorer).
func (v *Vault) StreamJSON() *StreamRestorer {
	return NewJSONStreamRestorer(v.Entries())
}

// mapStrings transforms every string in value, except those directly under a
// member for which leaves, if there is one, says so.
func mapStrings(value any, transform func(string) string, leaves func(key, text string) bool, depth int) any {
	if depth > maxDepth {
		return value
	}
	switch typed := value.(type) {
	case string:
		return transform(typed)
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, entry := range typed {
			if text, ok := entry.(string); ok && leaves != nil && leaves(key, text) {
				out[key] = text
				continue
			}
			out[key] = mapStrings(entry, transform, leaves, depth+1)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(typed))
		for key, entry := range typed {
			if leaves != nil && leaves(key, entry) {
				out[key] = entry
				continue
			}
			out[key] = transform(entry)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for i, entry := range typed {
			out[i] = mapStrings(entry, transform, leaves, depth+1)
		}
		return out
	case []string:
		out := make([]string, len(typed))
		for i, entry := range typed {
			out[i] = transform(entry)
		}
		return out
	default:
		return value
	}
}

// BuildRestorer returns a single-pass restorer for placeholder → original pairs.
// Longer placeholders are matched first, so a token that is a prefix of another
// cannot clobber its peer and restore the wrong secret.
func BuildRestorer(entries [][2]string) func(string) string {
	if len(entries) == 0 {
		return func(text string) string { return text }
	}
	ordered := make([][2]string, len(entries))
	copy(ordered, entries)
	sortByPlaceholderLength(ordered)
	pairs := make([]string, 0, len(ordered)*2)
	for _, entry := range ordered {
		pairs = append(pairs, entry[0], entry[1])
	}
	replacer := strings.NewReplacer(pairs...)
	return replacer.Replace
}

// jsonEscape returns value as it must appear inside a JSON string literal
// (FRS-1 §11): quote, backslash and control characters escaped, nothing else.
func jsonEscape(value string) string {
	const digits = "0123456789abcdef"
	var out strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch c {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\t':
			out.WriteString(`\t`)
		case '\n':
			out.WriteString(`\n`)
		case '\f':
			out.WriteString(`\f`)
		case '\r':
			out.WriteString(`\r`)
		default:
			if c < 0x20 {
				out.WriteString(`\u00`)
				out.WriteByte(digits[c>>4])
				out.WriteByte(digits[c&0xf])
			} else {
				out.WriteByte(c)
			}
		}
	}
	return out.String()
}

// EscapeEntriesForJSON returns the pairs with each original escaped for the
// inside of a JSON string literal. A placeholder can only sit inside a string
// in valid JSON, so an original spliced in this form keeps the JSON valid, and
// quotes, backslashes or control characters in it cannot end the string and
// add or replace fields.
func EscapeEntriesForJSON(entries [][2]string) [][2]string {
	out := make([][2]string, len(entries))
	for i, entry := range entries {
		out[i] = [2]string{entry[0], jsonEscape(entry[1])}
	}
	return out
}

func hex4(text string, at int) int {
	if at+4 > len(text) {
		return -1
	}
	unit, err := strconv.ParseUint(text[at:at+4], 16, 32)
	if err != nil {
		return -1
	}
	return int(unit)
}

// decodeJSONStringContent reads text as the content of a JSON string literal.
// It reports false when text is not valid content: an unescaped quote or
// control character, an unknown or cut-off escape, or a \u escape that leaves
// a lone surrogate (FRS-1 §11).
func decodeJSONStringContent(text string) (string, bool) {
	if !strings.ContainsRune(text, '\\') {
		return text, !strings.ContainsFunc(text, func(r rune) bool { return r == '"' || r < 0x20 })
	}
	var out strings.Builder
	for i := 0; i < len(text); {
		c := text[i]
		if c == '"' || c < 0x20 {
			return "", false
		}
		if c != '\\' {
			out.WriteByte(c)
			i++
			continue
		}
		if i+1 >= len(text) {
			return "", false
		}
		switch text[i+1] {
		case '"', '\\', '/':
			out.WriteByte(text[i+1])
			i += 2
			continue
		case 'b':
			out.WriteByte('\b')
			i += 2
			continue
		case 'f':
			out.WriteByte('\f')
			i += 2
			continue
		case 'n':
			out.WriteByte('\n')
			i += 2
			continue
		case 'r':
			out.WriteByte('\r')
			i += 2
			continue
		case 't':
			out.WriteByte('\t')
			i += 2
			continue
		case 'u':
		default:
			return "", false
		}
		unit := hex4(text, i+2)
		i += 6
		if unit < 0 || (unit >= 0xdc00 && unit <= 0xdfff) {
			return "", false
		}
		if unit >= 0xd800 && unit <= 0xdbff {
			low := -1
			if i+1 < len(text) && text[i] == '\\' && text[i+1] == 'u' {
				low = hex4(text, i+2)
			}
			if low < 0xdc00 || low > 0xdfff {
				return "", false
			}
			out.WriteRune(rune(0x10000 + (unit-0xd800)<<10 + (low - 0xdc00)))
			i += 6
			continue
		}
		out.WriteRune(rune(unit))
	}
	return out.String(), true
}

// IsJSONDocument reports whether text is a complete JSON object or array.
func IsJSONDocument(text string) bool {
	trimmed := strings.TrimLeft(text, " \t\n\r")
	if trimmed == "" || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	return json.Valid([]byte(text))
}

// BuildJSONAwareRestorer is BuildRestorer, except that a string which is a
// JSON object or array (tool-call arguments, JSON-mode output) gets the
// originals JSON-escaped, so it is still valid JSON with the same structure
// after the restore. Any other string gets the originals verbatim.
func BuildJSONAwareRestorer(entries [][2]string) func(string) string {
	if len(entries) == 0 {
		return func(text string) string { return text }
	}
	plain := BuildRestorer(entries)
	var escaped func(string) string
	return func(text string) string {
		restored := plain(text)
		if restored == text || !IsJSONDocument(text) {
			return restored
		}
		if escaped == nil {
			escaped = BuildRestorer(EscapeEntriesForJSON(entries))
		}
		return escaped(text)
	}
}

func sortByPlaceholderLength(entries [][2]string) {
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0 && len(entries[j][0]) > len(entries[j-1][0]); j-- {
			entries[j], entries[j-1] = entries[j-1], entries[j]
		}
	}
}

// StreamRestorer restores placeholders in a stream, even when one is split
// across chunks. It holds back the longest suffix of what it has buffered that
// could still turn out to be the start of a placeholder; everything before that
// is safe to emit immediately.
type StreamRestorer struct {
	restore      func(string) string
	placeholders []string
	buffer       string
}

// NewJSONStreamRestorer builds a stream restorer for text that is JSON
// (tool-call arguments, partial tool input, JSON-mode output): the originals go
// in JSON-escaped, so the assembled text stays valid JSON and a restored value
// cannot add or replace fields in it.
func NewJSONStreamRestorer(entries [][2]string) *StreamRestorer {
	return NewStreamRestorer(EscapeEntriesForJSON(entries))
}

// NewStreamRestorer builds a restorer for the given placeholder → original pairs.
func NewStreamRestorer(entries [][2]string) *StreamRestorer {
	placeholders := make([]string, 0, len(entries))
	for _, entry := range entries {
		placeholders = append(placeholders, entry[0])
	}
	return &StreamRestorer{restore: BuildRestorer(entries), placeholders: placeholders}
}

func (s *StreamRestorer) pendingPrefixLength() int {
	keep := 0
	for _, placeholder := range s.placeholders {
		limit := len(placeholder) - 1
		if len(s.buffer) < limit {
			limit = len(s.buffer)
		}
		for length := limit; length > keep; length-- {
			if strings.HasSuffix(s.buffer, placeholder[:length]) {
				keep = length
				break
			}
		}
	}
	return keep
}

// Push feeds a chunk and returns the text that is safe to display now.
func (s *StreamRestorer) Push(chunk string) string {
	s.buffer += chunk
	keep := s.pendingPrefixLength()
	cut := len(s.buffer) - keep
	emit := s.buffer[:cut]
	s.buffer = s.buffer[cut:]
	return s.restore(emit)
}

// Flush emits whatever is still held back once the stream ends.
func (s *StreamRestorer) Flush() string {
	out := s.restore(s.buffer)
	s.buffer = ""
	return out
}

// Session is a conversation-scoped vault. One session keeps one vault, so the
// same value maps to the same placeholder across every turn: mask the user's
// message on the way in, restore the model's answer on the way out.
type Session struct {
	options      Options
	vaultOptions VaultOptions
	vault        *Vault
}

// NewSession opens a conversation-scoped vault.
func NewSession(options Options, vaultOptions VaultOptions) (*Session, error) {
	vault, err := NewVault(options, vaultOptions)
	if err != nil {
		return nil, err
	}
	return &Session{options: options, vaultOptions: vaultOptions, vault: vault}, nil
}

// Vault exposes the underlying placeholder ↔ original map.
func (s *Session) Vault() *Vault { return s.vault }

// Redact masks a message before it reaches the model.
func (s *Session) Redact(value any) (any, error) { return s.vault.Redact(value) }

// Restore puts the originals back into the model's reply.
func (s *Session) Restore(value any) any { return s.vault.Restore(value) }

// Stream returns a restorer for a streamed reply.
func (s *Session) Stream() *StreamRestorer { return s.vault.Stream() }

// StreamJSON returns a stream restorer for a streamed reply that is JSON.
func (s *Session) StreamJSON() *StreamRestorer { return s.vault.StreamJSON() }

// Reset starts a fresh conversation with no carried-over mappings.
func (s *Session) Reset() error {
	vault, err := NewVault(s.options, s.vaultOptions)
	if err != nil {
		return err
	}
	s.vault = vault
	return nil
}
