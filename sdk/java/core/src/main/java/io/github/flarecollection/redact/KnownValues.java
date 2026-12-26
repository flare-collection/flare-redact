package io.github.flarecollection.redact;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Known values (SPEC §11): once the detectors have run over an input, every
 * string of the result is scanned again for the originals the vault holds. The
 * vault guards it with its own lock.
 */
final class KnownValues {
    /**
     * One string to look for: an original in the form it is searched for, or a
     * placeholder, which stays as it is.
     */
    private static final class Key {
        final char[] text;
        final String placeholder;
        boolean original;
        /**
         * Whether the original starts and ends with a word character. Its escaped
         * form can end in another one: a newline ends in the letter n.
         */
        final boolean wordStart;
        final boolean wordEnd;

        /** The longest other key that this one starts with. */
        Key prefix;
        /** How many keys lead up to this one through {@code prefix}, itself included. */
        int depth;
        /** A key further up that line, so a search along it takes logarithmic time. */
        Key jump;
        /** The longest one up the line that does not end inside a word of this one. */
        Key open;
        /** The longest one up the line that is a placeholder. */
        Key token;

        Key(String text) {
            this(text, null, false, false);
        }

        Key(String text, String placeholder, boolean wordStart, boolean wordEnd) {
            this.text = text.toCharArray();
            this.placeholder = placeholder;
            this.original = placeholder != null;
            this.wordStart = wordStart;
            this.wordEnd = wordEnd;
        }

        /** Set what follows from {@code near}, whose own links must be set already. */
        void link(Key near) {
            prefix = near;
            depth = near == null ? 1 : near.depth + 1;
            jump = near;
            open = near;
            token = near;
            if (near == null) {
                return;
            }
            Key far = near.jump;
            if (far != null && near.depth - far.depth == far.depth - (far.jump == null ? 0 : far.jump.depth)) {
                jump = far.jump;
            }
            if (near.original) {
                token = near.token;
                if (near.wordEnd && wordAt(text, near.text.length)) {
                    open = near.open;
                }
            }
        }
    }

    /**
     * The keys by first character, each list in ascending order. Every key that
     * matches at a position of a text is the last one that does not sort after the
     * rest of the text, or up its line of prefixes, so the cost hardly grows with
     * the number of stored values, whatever they look like.
     */
    private final Map<Character, List<Key>> plain = new HashMap<>();
    /** The same keys, with the originals JSON-escaped. */
    private final Map<Character, List<Key>> escaped = new HashMap<>();
    /** Placeholder, original pairs that are not filed yet. */
    private final List<String[]> added = new ArrayList<>();
    private boolean searched;

    /** Whether there is an original to look for. */
    boolean isSearched() {
        return searched;
    }

    /**
     * Whether an original is looked for in other text. Short values, and short
     * plain words such as {@code secret}, turn up in ordinary text; the upper
     * limit bounds the work a hostile value can cause.
     */
    private static boolean isSearchable(String original) {
        int length = original.codePointCount(0, original.length());
        if (length < 8) {
            return length >= 6 && !original.codePoints().allMatch(TermsMatcher::isLetterOrMark);
        }
        return length <= 8192;
    }

    /** Take in a new entry of the vault. The next scan files it. */
    void add(String placeholder, String original) {
        added.add(new String[] {placeholder, original});
        searched = searched || isSearchable(original);
    }

    private void fileAdded() {
        if (added.isEmpty()) {
            return;
        }
        List<Key> plainKeys = new ArrayList<>();
        List<Key> escapedKeys = new ArrayList<>();
        for (String[] entry : added) {
            String placeholder = entry[0];
            String original = entry[1];
            if (!placeholder.isEmpty()) {
                plainKeys.add(new Key(placeholder));
                escapedKeys.add(new Key(placeholder));
            }
            if (isSearchable(original)) {
                boolean wordStart = isWord(original.charAt(0));
                boolean wordEnd = isWord(original.charAt(original.length() - 1));
                plainKeys.add(new Key(original, placeholder, wordStart, wordEnd));
                escapedKeys.add(new Key(Json.escape(original), placeholder, wordStart, wordEnd));
            }
        }
        insertAll(plain, plainKeys);
        insertAll(escaped, escapedKeys);
        added.clear();
    }

    private static void insertAll(Map<Character, List<Key>> index, List<Key> added) {
        added.sort((a, b) -> Arrays.compare(a.text, b.text));
        int from = 0;
        while (from < added.size()) {
            char first = added.get(from).text[0];
            int to = from + 1;
            while (to < added.size() && added.get(to).text[0] == first) {
                to++;
            }
            insertSorted(index.computeIfAbsent(first, start -> new ArrayList<>()), added.subList(from, to));
            from = to;
        }
    }

    /**
     * File sorted keys in a sorted list, then link them and the longer keys that
     * start with one of them, each once.
     */
    private static void insertSorted(List<Key> keys, List<Key> added) {
        // Where the keys to link stand, in ascending order.
        List<Integer> fresh = new ArrayList<>();
        for (Key key : added) {
            int at = countNotAfter(keys, key.text, 0);
            Key before = at > 0 ? keys.get(at - 1) : null;
            if (before == null || !Arrays.equals(before.text, key.text)) {
                keys.add(at, key);
                fresh.add(at);
            } else if (before.original && !key.original) {
                // An original that reads like a placeholder: the placeholder stays.
                before.original = false;
                if (fresh.isEmpty() || fresh.get(fresh.size() - 1) != at - 1) {
                    fresh.add(at - 1);
                }
            }
        }
        int next = 0;
        while (next < fresh.size()) {
            int at = fresh.get(next);
            // The fresh keys that the current one starts with, and where the keys
            // that start with each of them end.
            Deque<Key> around = new ArrayDeque<>();
            Deque<Integer> ends = new ArrayDeque<>();
            for (int end = endOfStart(keys, at); at < end; at++) {
                Key key = keys.get(at);
                while (!ends.isEmpty() && ends.peek() <= at) {
                    around.pop();
                    ends.pop();
                }
                if (next < fresh.size() && fresh.get(next) == at) {
                    next++;
                    key.link(longestStart(at > 0 ? keys.get(at - 1) : null, key.text, 0));
                    around.push(key);
                    ends.push(endOfStart(keys, at));
                    continue;
                }
                Key nearest = around.element();
                key.link(key.prefix != null && key.prefix.text.length > nearest.text.length ? key.prefix : nearest);
            }
        }
    }

    /** Where the keys that start with the one at {@code at} end: they stand right after it. */
    private static int endOfStart(List<Key> keys, int at) {
        char[] start = keys.get(at).text;
        int low = at + 1;
        int high = keys.size();
        while (low < high) {
            int middle = (low + high) >>> 1;
            if (commonStart(start, keys.get(middle).text, 0) == start.length) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        return low;
    }

    /** How many of the sorted keys do not sort after the rest of {@code text} at {@code at}. */
    private static int countNotAfter(List<Key> keys, char[] text, int at) {
        int low = 0;
        int high = keys.size();
        while (low < high) {
            int middle = (low + high) >>> 1;
            char[] key = keys.get(middle).text;
            int common = commonStart(key, text, at);
            if (common == key.length || at + common < text.length && key[common] < text[at + common]) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        return low;
    }

    private static int commonStart(char[] key, char[] text, int at) {
        int length = Arrays.mismatch(key, 0, key.length, text, at, text.length);
        return length < 0 ? key.length : length;
    }

    /**
     * The longest key that the rest of {@code text} at {@code at} starts with, or
     * null, given the last key that does not sort after that rest.
     */
    private static Key longestStart(Key last, char[] text, int at) {
        if (last == null) {
            return null;
        }
        int common = commonStart(last.text, text, at);
        Key key = last;
        while (key != null && key.text.length > common) {
            key = key.jump != null && key.jump.text.length > common ? key.jump : key.prefix;
        }
        return key;
    }

    /**
     * Replace each occurrence of a stored original in {@code text} with its
     * placeholder. A placeholder already there is stepped over whole, so text
     * inside one is never replaced.
     */
    String hide(String text) {
        if (text == null || !searched) {
            return text;
        }
        fileAdded();
        boolean inJson = Restorers.isJsonDocument(text);
        Map<Character, List<Key>> index = inJson ? escaped : plain;
        char[] chars = text.toCharArray();
        StringBuilder out = new StringBuilder();
        int cursor = 0;
        // In a JSON document an original stands inside a string, where a number
        // cannot be, and never starts right after a backslash that starts an escape.
        boolean inString = false;
        boolean inEscape = false;
        int at = 0;
        while (at < chars.length) {
            int length = 1;
            Key key = find(index.getOrDefault(chars[at], Collections.emptyList()), chars, at,
                !inJson || inString && !inEscape);
            if (key != null) {
                length = key.text.length;
                if (key.original) {
                    out.append(chars, cursor, at - cursor).append(key.placeholder);
                    cursor = at + length;
                }
            }
            for (int end = at + length; at < end; at++) {
                if (inEscape) {
                    inEscape = false;
                } else if (chars[at] == '\\') {
                    inEscape = true;
                } else if (chars[at] == '"') {
                    inString = !inString;
                }
            }
        }
        return cursor == 0 ? text : out.append(chars, cursor, chars.length - cursor).toString();
    }

    /**
     * The longest key that stands at {@code at}, or null. An original must not be
     * cut out of a longer word or number, and stands only where originals are
     * allowed. All originals that match at one position begin with the same
     * character, so when one cannot start there, none can.
     */
    private static Key find(List<Key> keys, char[] text, int at, boolean allowed) {
        int count = countNotAfter(keys, text, at);
        Key key = count == 0 ? null : longestStart(keys.get(count - 1), text, at);
        if (key == null || !key.original) {
            return key;
        }
        if (!allowed || key.wordStart && at > 0 && isWord(text[at - 1]) && !afterEscape(text, at)) {
            return key.token;
        }
        return key.wordEnd && wordAt(text, at + key.text.length) ? key.open : key;
    }

    private static boolean wordAt(char[] text, int at) {
        return at < text.length && isWord(text[at]);
    }

    /**
     * An ASCII letter, a digit or {@code _}. Other letters do not count: Chinese,
     * Japanese, Korean and Thai text puts a value right next to its own words.
     */
    private static boolean isWord(char c) {
        return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_';
    }

    /** How many backslashes stand right before {@code end}. */
    private static int backslashesBefore(char[] text, int end) {
        int at = end;
        while (at > 0 && text[at - 1] == '\\') {
            at--;
        }
        return end - at;
    }

    /**
     * Whether the text before {@code at} ends in a JSON escape, a short one or one
     * with four hex digits: its backslash has an even number of them before it.
     */
    private static boolean afterEscape(char[] text, int at) {
        if ("bfnrt".indexOf(text[at - 1]) >= 0 && backslashesBefore(text, at - 1) % 2 == 1) {
            return true;
        }
        return at > 5 && text[at - 5] == 'u' && Json.hex4(new String(text, at - 4, 4), 0) >= 0
            && backslashesBefore(text, at - 5) % 2 == 1;
    }
}
