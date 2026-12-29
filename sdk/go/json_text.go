package flareredact

import (
	"regexp"
	"strings"
)

// JSON held in text: a log line, a request body, a file. A mask is not a JSON
// number, so where one takes the place of a number it needs quotes, or the text
// around it stops being JSON (SPEC section 7).

type jsonNumber struct {
	start, end int
	// quote opens and closes a string here: `"`, or `\"` in JSON inside a string.
	quote string
}

var wholeJSONNumber = regexp.MustCompile(`^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$`)

// longestJSONNumber bounds the look back from each finding; no JSON number worth
// masking is longer.
const longestJSONNumber = 64

func isJSONSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isJSONNumberByte(c byte) bool {
	return isDigit(c) || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E'
}

func skipDigits(text string, at int) int {
	for at < len(text) && isDigit(text[at]) {
		at++
	}
	return at
}

// jsonNumberEnd returns where the number that starts at start ends, or start
// when none does.
func jsonNumberEnd(text string, start int) int {
	at := start
	if at < len(text) && text[at] == '-' {
		at++
	}
	end := skipDigits(text, at)
	if end == at {
		return start
	}
	if end < len(text) && text[end] == '.' {
		if fraction := skipDigits(text, end+1); fraction > end+1 {
			end = fraction
		}
	}
	if end < len(text) && (text[end] == 'e' || text[end] == 'E') {
		at = end + 1
		if at < len(text) && (text[at] == '+' || text[at] == '-') {
			at++
		}
		if exponent := skipDigits(text, at); exponent > at {
			end = exponent
		}
	}
	return end
}

// jsonNumberAt finds the bare number that holds position at, when it is the value
// of a JSON member ("pan": 4111... before a comma or a closing bracket) or the
// first element of an array that is. With inArray, any array element counts, when
// that function says the position is in one.
func jsonNumberAt(text string, at int, inArray func(int) bool) (jsonNumber, bool) {
	start := at
	for start > 0 && isJSONNumberByte(text[start-1]) {
		if at-start >= longestJSONNumber {
			return jsonNumber{}, false
		}
		start--
	}
	end := jsonNumberEnd(text, start)
	if end <= at {
		return jsonNumber{}, false
	}
	next := end
	for next < len(text) && isJSONSpace(text[next]) {
		next++
	}
	if next >= len(text) || (text[next] != ',' && text[next] != '}' && text[next] != ']') {
		return jsonNumber{}, false
	}
	before := start - 1
	for before >= 0 && isJSONSpace(text[before]) {
		before--
	}
	inList := before >= 0 && (text[before] == '[' || text[before] == ',')
	for before >= 0 && (text[before] == '[' || isJSONSpace(text[before])) {
		before--
	}
	if before >= 0 && text[before] == ':' {
		before--
		for before >= 0 && isJSONSpace(text[before]) {
			before--
		}
		switch {
		case before < 0 || text[before] != '"':
			return jsonNumber{}, false
		case before < 1 || text[before-1] != '\\':
			return jsonNumber{start, end, `"`}, true
		case before >= 2 && text[before-2] == '\\':
			return jsonNumber{}, false
		}
		return jsonNumber{start, end, `\"`}, true
	}
	if inList && inArray != nil && inArray(start) {
		return jsonNumber{start, end, `"`}, true
	}
	return jsonNumber{}, false
}

// arrayPositions returns an inArray for jsonNumberAt: the text is a JSON document
// and the position is outside its strings. Ask from left to right; the text is
// parsed at most once, and only when a number after [ or a comma was found.
func arrayPositions(text string) func(int) bool {
	parsed, document, inString := false, false, false
	scanned := 0
	return func(start int) bool {
		if !parsed {
			parsed, document = true, IsJSONDocument(text)
		}
		if !document {
			return false
		}
		for ; scanned < start; scanned++ {
			if text[scanned] == '"' {
				inString = !inString
			} else if inString && text[scanned] == '\\' {
				scanned++
			}
		}
		return !inString
	}
}

// endOfJSONNumber cuts a finding short. An unquoted value runs up to white space,
// a quote or a comma, so in {"password":12345678} it takes the bracket along.
// Where what comes before the brackets is the number of a JSON member, the finding
// ends with it.
func endOfJSONNumber(text string, start, end int, keep func(string) (string, string, bool)) int {
	brackets := end
	if text[end-1] == '"' {
		// JSON inside a string: the quote that closes the string came along too.
		brackets--
	}
	cut := brackets
	for cut > start && (text[cut-1] == '}' || text[cut-1] == ']') {
		cut--
	}
	if cut == brackets {
		return end
	}
	prefix, _, ok := keep(text[start:cut])
	if !ok {
		return end
	}
	at := start + len(prefix)
	if number, ok := jsonNumberAt(text, at, nil); ok && number.start == at && number.end == cut {
		return cut
	}
	return end
}

// maskHits writes text with every hit replaced. A mask in place of a bare number
// would break the JSON around it, so it becomes a string, sign and fraction
// included.
func maskHits(text string, hits []hit, replacement func(hit) string) string {
	inArray := arrayPositions(text)
	var out strings.Builder
	out.Grow(len(text))
	cursor := 0
	for i, h := range hits {
		replaced := replacement(h)
		// Findings that end in anything but a digit are no number.
		if h.value != "" && isDigit(h.value[len(h.value)-1]) {
			prefix := ""
			if h.detector.keep != nil {
				prefix, _, _ = h.detector.keep(h.value)
			}
			next := len(text)
			if i+1 < len(hits) {
				next = hits[i+1].start
			}
			at := h.start + len(prefix)
			if strings.HasPrefix(replaced, prefix) {
				number, ok := jsonNumberAt(text, at, inArray)
				if ok && cursor <= number.start && h.end <= number.end && number.end <= next {
					value := text[number.start:at] + replaced[len(prefix):] + text[h.end:number.end]
					from := h.start
					if number.start < from {
						from = number.start
					}
					out.WriteString(text[cursor:from])
					out.WriteString(prefix)
					if !wholeJSONNumber.MatchString(value) {
						value = number.quote + value + number.quote
					}
					out.WriteString(value)
					cursor = number.end
					continue
				}
			}
		}
		out.WriteString(text[cursor:h.start])
		out.WriteString(replaced)
		cursor = h.end
	}
	out.WriteString(text[cursor:])
	return out.String()
}
