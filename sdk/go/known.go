package flareredact

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Known values (SPEC section 11): once the detectors have run over an input,
// every string of the result is scanned again for the originals the vault holds.

// knownKey is one string to look for: an original in the form it is searched
// for, or a placeholder, which stays as it is.
type knownKey struct {
	text        string
	placeholder string
	original    bool
	// Whether the original starts and ends with a word character. Its escaped
	// form can end in another one: a newline ends in the letter n.
	wordStart, wordEnd bool

	// The longest other key that this one starts with, and how many keys lead
	// up to this one that way, itself included.
	prefix *knownKey
	depth  int
	// A key further up that line, so a search along it takes logarithmic time.
	jump *knownKey
	// The longest one up the line that does not end inside a word of this one.
	open *knownKey
	// The longest one up the line that is a placeholder.
	token *knownKey
}

// link sets what follows from prefix, whose own links must be set already.
func (key *knownKey) link(prefix *knownKey) {
	key.prefix, key.depth = prefix, 1
	key.jump, key.open, key.token = nil, nil, nil
	if prefix == nil {
		return
	}
	key.depth = prefix.depth + 1
	key.jump = prefix
	if far := prefix.jump; far != nil {
		beyond := 0
		if far.jump != nil {
			beyond = far.jump.depth
		}
		if prefix.depth-far.depth == far.depth-beyond {
			key.jump = far.jump
		}
	}
	key.open, key.token = prefix, prefix
	if prefix.original {
		key.token = prefix.token
		if prefix.wordEnd && wordAt(key.text, len(prefix.text)) {
			key.open = prefix.open
		}
	}
}

// knownIndex holds the keys by first byte, each list in ascending order. Every
// key that matches at a position of a text is the last one that does not sort
// after the rest of the text, or up its line of prefixes, so the cost hardly
// grows with the number of stored values, whatever they look like.
type knownIndex map[byte][]*knownKey

// knownValues finds the values of a vault in a text. The vault guards it with
// its own lock.
type knownValues struct {
	plain    knownIndex
	escaped  knownIndex // the same keys, with the originals JSON-escaped
	added    [][2]string
	searched bool // whether there is an original to look for
}

func newKnownValues() knownValues {
	return knownValues{plain: knownIndex{}, escaped: knownIndex{}}
}

// isSearchable says whether an original is looked for in other text. Short
// values, and short plain words such as "secret", turn up in ordinary text; the
// upper limit bounds the work a hostile value can cause.
func isSearchable(original string) bool {
	length := utf8.RuneCountInString(original)
	if length < 8 {
		return length >= 6 && strings.ContainsFunc(original, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsMark(r)
		})
	}
	return length <= 8192
}

// add takes in a new entry of the vault. The next scan files it.
func (k *knownValues) add(placeholder, original string) {
	k.added = append(k.added, [2]string{placeholder, original})
	k.searched = k.searched || isSearchable(original)
}

func (k *knownValues) fileAdded() {
	if len(k.added) == 0 {
		return
	}
	var plain, escaped []*knownKey
	for _, entry := range k.added {
		placeholder, original := entry[0], entry[1]
		if placeholder != "" {
			plain = append(plain, &knownKey{text: placeholder})
			escaped = append(escaped, &knownKey{text: placeholder})
		}
		if isSearchable(original) {
			key := knownKey{text: original, placeholder: placeholder, original: true}
			key.wordStart, key.wordEnd = wordAt(original, 0), wordAt(original, len(original)-1)
			inJSON := key
			inJSON.text = jsonEscape(original)
			plain, escaped = append(plain, &key), append(escaped, &inJSON)
		}
	}
	k.plain.insertAll(plain)
	k.escaped.insertAll(escaped)
	k.added = nil
}

func (index knownIndex) insertAll(added []*knownKey) {
	sort.Slice(added, func(i, j int) bool { return added[i].text < added[j].text })
	for len(added) > 0 {
		first := added[0].text[0]
		same := sort.Search(len(added), func(i int) bool { return added[i].text[0] > first })
		index[first] = insertSorted(index[first], added[:same])
		added = added[same:]
	}
}

// insertSorted files sorted keys in a sorted list, then links them and the longer
// keys that start with one of them, each once.
func insertSorted(keys, added []*knownKey) []*knownKey {
	var fresh []int // where the keys to link stand, in ascending order
	for _, key := range added {
		at := countNotAfter(keys, key.text)
		if at == 0 || keys[at-1].text != key.text {
			keys = append(keys, nil)
			copy(keys[at+1:], keys[at:])
			keys[at] = key
			fresh = append(fresh, at)
		} else if same := keys[at-1]; same.original && !key.original {
			// An original that reads like a placeholder: the placeholder stays.
			same.original = false
			if len(fresh) == 0 || fresh[len(fresh)-1] != at-1 {
				fresh = append(fresh, at-1)
			}
		}
	}
	type span struct {
		key *knownKey
		end int
	}
	for len(fresh) > 0 {
		at := fresh[0]
		// The fresh keys that the current one starts with, each with the end of its
		// range.
		var around []span
		for end := endOfStart(keys, at); at < end; at++ {
			key := keys[at]
			for len(around) > 0 && around[len(around)-1].end <= at {
				around = around[:len(around)-1]
			}
			if len(fresh) > 0 && fresh[0] == at {
				fresh = fresh[1:]
				key.link(longestStart(keys[:at], key.text))
				around = append(around, span{key, endOfStart(keys, at)})
				continue
			}
			nearest := around[len(around)-1].key
			if key.prefix != nil && len(key.prefix.text) > len(nearest.text) {
				nearest = key.prefix
			}
			key.link(nearest)
		}
	}
	return keys
}

// endOfStart returns where the keys that start with the one at a position end:
// they stand right after it.
func endOfStart(keys []*knownKey, at int) int {
	longer := keys[at+1:]
	return at + 1 + sort.Search(len(longer), func(i int) bool { return !strings.HasPrefix(longer[i].text, keys[at].text) })
}

// countNotAfter returns how many of the sorted keys do not sort after text.
func countNotAfter(keys []*knownKey, text string) int {
	return sort.Search(len(keys), func(i int) bool { return keys[i].text > text })
}

// longestStart returns the longest key that text starts with, or nil, given the
// sorted keys that do not sort after text.
func longestStart(keys []*knownKey, text string) *knownKey {
	if len(keys) == 0 {
		return nil
	}
	key := keys[len(keys)-1]
	if strings.HasPrefix(text, key.text) {
		return key
	}
	if key.prefix == nil {
		return nil
	}
	common := commonStart(key.text, text)
	for key != nil && len(key.text) > common {
		if key.jump != nil && len(key.jump.text) > common {
			key = key.jump
		} else {
			key = key.prefix
		}
	}
	return key
}

func commonStart(a, b string) int {
	const block = 64 // compared at once, so a long value stays cheap
	length, at := min(len(a), len(b)), 0
	for at+block <= length && a[at:at+block] == b[at:at+block] {
		at += block
	}
	for at < length && a[at] == b[at] {
		at++
	}
	return at
}

// find returns the longest key that stands in text at a position, or nil. An
// original must not be cut out of a longer word or number, and stands only where
// originals are allowed. All originals that match at one position begin with the
// same character, so when one cannot start there, none can.
func (index knownIndex) find(text string, at int, allowed bool) *knownKey {
	keys, rest := index[text[at]], text[at:]
	key := longestStart(keys[:countNotAfter(keys, rest)], rest)
	if key == nil || !key.original {
		return key
	}
	if !allowed || key.wordStart && at > 0 && wordAt(text, at-1) && !afterEscape(text, at) {
		return key.token
	}
	if key.wordEnd && wordAt(text, at+len(key.text)) {
		return key.open
	}
	return key
}

// hide replaces each occurrence of a stored original in text with its
// placeholder. A placeholder already there is stepped over whole, so text inside
// one is never replaced.
func (k *knownValues) hide(text string) string {
	if !k.searched {
		return text
	}
	k.fileAdded()
	index, inJSON := k.plain, IsJSONDocument(text)
	if inJSON {
		index = k.escaped
	}
	var out strings.Builder
	cursor := 0
	// In a JSON document an original stands inside a string, where a number cannot
	// be, and never starts right after a backslash that starts an escape.
	inString, inEscape := false, false
	for at := 0; at < len(text); {
		length := 1
		if key := index.find(text, at, !inJSON || inString && !inEscape); key != nil {
			length = len(key.text)
			if key.original {
				out.WriteString(text[cursor:at])
				out.WriteString(key.placeholder)
				cursor = at + length
			}
		}
		for end := at + length; at < end; at++ {
			switch {
			case inEscape:
				inEscape = false
			case text[at] == '\\':
				inEscape = true
			case text[at] == '"':
				inString = !inString
			}
		}
	}
	if cursor == 0 {
		return text
	}
	out.WriteString(text[cursor:])
	return out.String()
}

// wordAt says whether an ASCII letter, a digit or _ stands at a position. Other
// letters do not count: Chinese, Japanese, Korean and Thai text puts a value
// right next to its own words.
func wordAt(text string, at int) bool {
	if at >= len(text) {
		return false
	}
	c := text[at]
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func trailingBackslashes(text string) int {
	return len(text) - len(strings.TrimRight(text, `\`))
}

// placeholderSizes tells how long the placeholders of a vault are, by the byte
// they start with, and which bytes they end with: enough to skip nearly every
// other text.
type placeholderSizes struct {
	lengths map[byte][]int // longest first
	ends    [256]bool
}

func (p *placeholderSizes) add(placeholder string) {
	if placeholder == "" {
		return
	}
	first, length := placeholder[0], len(placeholder)
	p.ends[placeholder[length-1]] = true
	lengths := p.lengths[first]
	at := sort.Search(len(lengths), func(i int) bool { return lengths[i] <= length })
	if at < len(lengths) && lengths[at] == length {
		return
	}
	lengths = append(lengths, 0)
	copy(lengths[at+1:], lengths[at:])
	lengths[at] = length
	p.lengths[first] = lengths
}

// split cuts text at the placeholders in it: every second part, from the second
// on, is one, and the parts around them can be empty.
func (p *placeholderSizes) split(text string, held map[string]string) []string {
	var parts []string
	cursor := 0
	for at := 0; at < len(text); at++ {
		for _, length := range p.lengths[text[at]] {
			end := at + length
			if end > len(text) || !p.ends[text[end-1]] {
				continue
			}
			if _, ok := held[text[at:end]]; ok {
				parts = append(parts, text[cursor:at], text[at:end])
				cursor = end
				at = end - 1
				break
			}
		}
	}
	return append(parts, text[cursor:])
}

// afterEscape says whether the text before a position ends in a JSON escape such
// as \n or \u0020: its backslash has an even number of backslashes before it.
func afterEscape(text string, at int) bool {
	if at > 1 && strings.IndexByte("bfnrt", text[at-1]) >= 0 && trailingBackslashes(text[:at-1])%2 == 1 {
		return true
	}
	return at > 5 && text[at-5] == 'u' && hex4(text, at-4) >= 0 && trailingBackslashes(text[:at-5])%2 == 1
}
