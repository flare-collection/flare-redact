package io.github.flarecollection.redact;

import java.util.List;
import java.util.function.Function;
import java.util.function.IntPredicate;

/**
 * JSON held in text: a log line, a request body, a file. A mask is not a JSON
 * number, so where one takes the place of a number it needs quotes, or the text
 * around it stops being JSON (SPEC section 7).
 */
final class JsonText {
    /** No JSON number worth masking is longer; it bounds the look back from each finding. */
    private static final int LONGEST_NUMBER = 64;

    private JsonText() {
    }

    /** A bare number, and the quote that opens and closes a string where it stands. */
    private static final class Number {
        final int start;
        final int end;
        final String quote;

        Number(int start, int end, String quote) {
            this.start = start;
            this.end = end;
            this.quote = quote;
        }
    }

    private static boolean isSpace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r';
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private static boolean isNumberChar(char c) {
        return isDigit(c) || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E';
    }

    private static boolean is(String text, int at, char c) {
        return at >= 0 && at < text.length() && text.charAt(at) == c;
    }

    private static int skipDigits(String text, int at) {
        int i = at;
        while (i < text.length() && isDigit(text.charAt(i))) {
            i++;
        }
        return i;
    }

    /** Where the number that starts at {@code start} ends, or {@code start} when none does. */
    private static int numberEnd(String text, int start) {
        int digits = is(text, start, '-') ? start + 1 : start;
        int end = skipDigits(text, digits);
        if (end == digits) {
            return start;
        }
        if (is(text, end, '.')) {
            int fraction = skipDigits(text, end + 1);
            if (fraction > end + 1) {
                end = fraction;
            }
        }
        if (is(text, end, 'e') || is(text, end, 'E')) {
            digits = is(text, end + 1, '+') || is(text, end + 1, '-') ? end + 2 : end + 1;
            int exponent = skipDigits(text, digits);
            if (exponent > digits) {
                end = exponent;
            }
        }
        return end;
    }

    /** Whether {@code text} can stand in JSON without quotes, as a surrogate number can. */
    private static boolean isNumber(String text) {
        int first = is(text, 0, '-') ? 1 : 0;
        boolean leadingZero = is(text, first, '0') && first + 1 < text.length() && isDigit(text.charAt(first + 1));
        return !text.isEmpty() && !leadingZero && numberEnd(text, 0) == text.length();
    }

    /**
     * The bare number that holds position {@code at}, when it is the value of a JSON
     * member ({@code "pan": 4111} before a comma or a closing bracket) or the first
     * element of an array that is. With {@code inArray}, any array element counts,
     * when that test says the position is in one.
     */
    private static Number numberAt(String text, int at, IntPredicate inArray) {
        int start = at;
        while (start > 0 && isNumberChar(text.charAt(start - 1))) {
            if (at - start >= LONGEST_NUMBER) {
                return null;
            }
            start--;
        }
        int end = numberEnd(text, start);
        if (end <= at) {
            return null;
        }
        int next = end;
        while (next < text.length() && isSpace(text.charAt(next))) {
            next++;
        }
        if (!is(text, next, ',') && !is(text, next, '}') && !is(text, next, ']')) {
            return null;
        }
        int before = start - 1;
        while (before >= 0 && isSpace(text.charAt(before))) {
            before--;
        }
        boolean inList = is(text, before, '[') || is(text, before, ',');
        while (before >= 0 && (text.charAt(before) == '[' || isSpace(text.charAt(before)))) {
            before--;
        }
        if (is(text, before, ':')) {
            before--;
            while (before >= 0 && isSpace(text.charAt(before))) {
                before--;
            }
            if (!is(text, before, '"')) {
                return null;
            }
            if (!is(text, before - 1, '\\')) {
                return new Number(start, end, "\"");
            }
            return is(text, before - 2, '\\') ? null : new Number(start, end, "\\\"");
        }
        return inList && inArray != null && inArray.test(start) ? new Number(start, end, "\"") : null;
    }

    /**
     * Whether a position is outside the strings of a text that is a JSON document. Ask
     * from left to right; the text is parsed at most once, and only when a number after
     * {@code [} or a comma was found.
     */
    private static final class ArrayPositions implements IntPredicate {
        private final String text;
        private Boolean document;
        private int scanned;
        private boolean inString;

        ArrayPositions(String text) {
            this.text = text;
        }

        @Override
        public boolean test(int start) {
            if (document == null) {
                document = Restorers.isJsonDocument(text);
            }
            if (!document) {
                return false;
            }
            for (; scanned < start; scanned++) {
                if (text.charAt(scanned) == '"') {
                    inString = !inString;
                } else if (inString && text.charAt(scanned) == '\\') {
                    scanned++;
                }
            }
            return !inString;
        }
    }

    /**
     * An unquoted value runs up to white space, a quote or a comma, so in
     * <code>{"password":12345678}</code> it takes the bracket along. Where what comes
     * before the brackets is the number of a JSON member, the finding ends with it.
     */
    static int endOfNumber(String text, int start, int end, Detector detector) {
        // JSON inside a string: the quote that closes the string came along too.
        int brackets = text.charAt(end - 1) == '"' ? end - 1 : end;
        int cut = brackets;
        while (cut > start && (text.charAt(cut - 1) == '}' || text.charAt(cut - 1) == ']')) {
            cut--;
        }
        if (cut == brackets) {
            return end;
        }
        String[] kept = detector.kept(text.substring(start, cut));
        if (kept == null) {
            return end;
        }
        int at = start + kept[0].length();
        Number number = numberAt(text, at, null);
        return number != null && number.start == at && number.end == cut ? cut : end;
    }

    /**
     * The text with every hit replaced. A mask in place of a bare number would break the
     * JSON around it, so it becomes a string, sign and fraction included.
     */
    static String mask(String text, List<Policy.Hit> hits, Function<Policy.Hit, String> replacement) {
        IntPredicate inArray = new ArrayPositions(text);
        StringBuilder out = new StringBuilder(text.length() + 16);
        int cursor = 0;
        for (int i = 0; i < hits.size(); i++) {
            Policy.Hit hit = hits.get(i);
            String replaced = replacement.apply(hit);
            // Findings that end in anything but a digit are no number.
            if (replaced != null && isDigit(text.charAt(hit.end - 1))) {
                String[] kept = hit.detector.kept(hit.value);
                String prefix = kept == null ? "" : kept[0];
                int at = hit.start + prefix.length();
                int next = i + 1 < hits.size() ? hits.get(i + 1).start : text.length();
                Number number = replaced.startsWith(prefix) ? numberAt(text, at, inArray) : null;
                if (number != null && cursor <= number.start && hit.end <= number.end && number.end <= next) {
                    String value = text.substring(number.start, at) + replaced.substring(prefix.length())
                        + text.substring(hit.end, number.end);
                    String quote = isNumber(value) ? "" : number.quote;
                    out.append(text, cursor, Math.min(hit.start, number.start));
                    out.append(prefix).append(quote).append(value).append(quote);
                    cursor = number.end;
                    continue;
                }
            }
            out.append(text, cursor, hit.start);
            out.append(replaced);
            cursor = hit.end;
        }
        return out.append(text, cursor, text.length()).toString();
    }
}
