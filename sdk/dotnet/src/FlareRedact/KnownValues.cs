using System;
using System.Collections.Generic;
using System.Text;

namespace FlareRedact
{
    /// <summary>
    /// Known values (SPEC §11): once the detectors have run over an input, every string of the
    /// result is scanned again for the originals the vault holds. The vault guards it with its own
    /// lock.
    /// </summary>
    internal sealed class KnownValues
    {
        /// <summary>
        /// One string to look for: an original in the form it is searched for, or a placeholder,
        /// which stays as it is.
        /// </summary>
        private sealed class Key
        {
            internal readonly string Text;
            internal readonly string? Placeholder;
            internal bool Original;

            // Whether the original starts and ends with a word character. Its escaped form can end
            // in another one: a newline ends in the letter n.
            internal readonly bool WordStart;
            internal readonly bool WordEnd;

            /// <summary>The longest other key that this one starts with.</summary>
            internal Key? Prefix;

            /// <summary>How many keys lead up to this one through <see cref="Prefix"/>, itself included.</summary>
            private int _depth;

            /// <summary>A key further up that line, so a search along it takes logarithmic time.</summary>
            internal Key? Jump;

            /// <summary>The longest one up the line that does not end inside a word of this one.</summary>
            internal Key? Open;

            /// <summary>The longest one up the line that is a placeholder.</summary>
            internal Key? Token;

            internal Key(string text, string? placeholder = null, bool wordStart = false, bool wordEnd = false)
            {
                Text = text;
                Placeholder = placeholder;
                Original = placeholder != null;
                WordStart = wordStart;
                WordEnd = wordEnd;
            }

            /// <summary>Set what follows from a prefix, whose own links must be set already.</summary>
            internal void Link(Key? prefix)
            {
                Prefix = Jump = Open = Token = prefix;
                _depth = prefix == null ? 1 : prefix._depth + 1;
                if (prefix == null) return;
                Key? far = prefix.Jump;
                if (far != null && prefix._depth - far._depth == far._depth - (far.Jump?._depth ?? 0)) Jump = far.Jump;
                if (!prefix.Original) return;
                Token = prefix.Token;
                if (prefix.WordEnd && WordAt(Text, prefix.Text.Length)) Open = prefix.Open;
            }
        }

        /// <summary>
        /// The keys by first character, each list in ascending order. Every key that matches at a
        /// position of a text is the last one that does not sort after the rest of the text, or up
        /// its line of prefixes, so the cost hardly grows with the number of stored values, whatever
        /// they look like.
        /// </summary>
        private readonly Dictionary<char, List<Key>> _plain = new Dictionary<char, List<Key>>();

        /// <summary>The same keys, with the originals JSON-escaped.</summary>
        private readonly Dictionary<char, List<Key>> _escaped = new Dictionary<char, List<Key>>();

        /// <summary>Placeholder, original pairs that are not filed yet.</summary>
        private readonly List<KeyValuePair<string, string>> _added = new List<KeyValuePair<string, string>>();

        /// <summary>Whether there is an original to look for.</summary>
        internal bool IsSearched { get; private set; }

        /// <summary>
        /// Whether an original is looked for in other text. Short values, and short plain words such
        /// as <c>secret</c>, turn up in ordinary text; the upper limit bounds the work a hostile
        /// value can cause.
        /// </summary>
        private static bool IsSearchable(string original)
        {
            int length = TermsMatcher.CodePointCount(original);
            if (length >= 8) return length <= 8192;
            if (length < 6) return false;
            for (int i = 0; i < original.Length; i++)
            {
                int code = PatternTranslator.CodePointAt(original, i);
                if (!TermsMatcher.IsLetterOrMark(code)) return true;
                if (code > 0xFFFF) i++;
            }
            return false;
        }

        /// <summary>Take in a new entry of the vault. The next scan files it.</summary>
        internal void Add(string placeholder, string original)
        {
            _added.Add(new KeyValuePair<string, string>(placeholder, original));
            IsSearched = IsSearched || IsSearchable(original);
        }

        private void FileAdded()
        {
            if (_added.Count == 0) return;
            var plain = new List<Key>();
            var escaped = new List<Key>();
            foreach (KeyValuePair<string, string> entry in _added)
            {
                string original = entry.Value;
                if (entry.Key.Length > 0)
                {
                    plain.Add(new Key(entry.Key));
                    escaped.Add(new Key(entry.Key));
                }
                if (!IsSearchable(original)) continue;
                bool wordStart = WordAt(original, 0);
                bool wordEnd = WordAt(original, original.Length - 1);
                plain.Add(new Key(original, entry.Key, wordStart, wordEnd));
                escaped.Add(new Key(Json.Escape(original), entry.Key, wordStart, wordEnd));
            }
            InsertAll(_plain, plain);
            InsertAll(_escaped, escaped);
            _added.Clear();
        }

        private static void InsertAll(Dictionary<char, List<Key>> index, List<Key> added)
        {
            added.Sort((a, b) => string.CompareOrdinal(a.Text, b.Text));
            for (int from = 0, to; from < added.Count; from = to)
            {
                char first = added[from].Text[0];
                to = from + 1;
                while (to < added.Count && added[to].Text[0] == first) to++;
                if (!index.TryGetValue(first, out List<Key>? keys)) index[first] = keys = new List<Key>();
                InsertSorted(keys, added.GetRange(from, to - from));
            }
        }

        /// <summary>
        /// File sorted keys in a sorted list, then link them and the longer keys that start with one
        /// of them, each once.
        /// </summary>
        private static void InsertSorted(List<Key> keys, List<Key> added)
        {
            // Where the keys to link stand, in ascending order.
            var fresh = new List<int>();
            foreach (Key key in added)
            {
                int at = CountNotAfter(keys, key.Text, 0);
                Key? before = at > 0 ? keys[at - 1] : null;
                if (before == null || !string.Equals(before.Text, key.Text, StringComparison.Ordinal))
                {
                    keys.Insert(at, key);
                    fresh.Add(at);
                }
                else if (before.Original && !key.Original)
                {
                    // An original that reads like a placeholder: the placeholder stays.
                    before.Original = false;
                    if (fresh.Count == 0 || fresh[fresh.Count - 1] != at - 1) fresh.Add(at - 1);
                }
            }
            int next = 0;
            while (next < fresh.Count)
            {
                // The fresh keys that the current one starts with, each with the end of its range.
                var around = new Stack<KeyValuePair<Key, int>>();
                int start = fresh[next];
                int end = EndOfStart(keys, start);
                for (int at = start; at < end; at++)
                {
                    Key key = keys[at];
                    while (around.Count > 0 && around.Peek().Value <= at) around.Pop();
                    if (next < fresh.Count && fresh[next] == at)
                    {
                        next++;
                        key.Link(LongestStart(at > 0 ? keys[at - 1] : null, key.Text, 0));
                        around.Push(new KeyValuePair<Key, int>(key, EndOfStart(keys, at)));
                        continue;
                    }
                    Key nearest = around.Peek().Key;
                    key.Link(key.Prefix != null && key.Prefix.Text.Length > nearest.Text.Length ? key.Prefix : nearest);
                }
            }
        }

        /// <summary>Where the keys that start with the one at a position end: they stand right after it.</summary>
        private static int EndOfStart(List<Key> keys, int at)
        {
            string start = keys[at].Text;
            int low = at + 1;
            int high = keys.Count;
            while (low < high)
            {
                int middle = (low + high) / 2;
                if (keys[middle].Text.StartsWith(start, StringComparison.Ordinal)) low = middle + 1;
                else high = middle;
            }
            return low;
        }

        /// <summary>How many of the sorted keys do not sort after the rest of a text.</summary>
        private static int CountNotAfter(List<Key> keys, string text, int at)
        {
            int low = 0;
            int high = keys.Count;
            while (low < high)
            {
                int middle = (low + high) / 2;
                string key = keys[middle].Text;
                if (string.CompareOrdinal(key, 0, text, at, key.Length) <= 0) low = middle + 1;
                else high = middle;
            }
            return low;
        }

        private static int CommonStart(string key, string text, int at)
        {
            const int Block = 64; // compared at once, so a long value stays cheap
            int length = Math.Min(key.Length, text.Length - at);
            int common = 0;
            while (common + Block <= length && string.CompareOrdinal(key, common, text, at + common, Block) == 0) common += Block;
            while (common < length && key[common] == text[at + common]) common++;
            return common;
        }

        /// <summary>
        /// The longest key that the rest of a text starts with, or null, given the last key that does
        /// not sort after that rest.
        /// </summary>
        private static Key? LongestStart(Key? last, string text, int at)
        {
            if (last == null) return null;
            if (string.CompareOrdinal(last.Text, 0, text, at, last.Text.Length) == 0) return last;
            if (last.Prefix == null) return null;
            int common = CommonStart(last.Text, text, at);
            Key? key = last;
            while (key != null && key.Text.Length > common)
            {
                key = key.Jump != null && key.Jump.Text.Length > common ? key.Jump : key.Prefix;
            }
            return key;
        }

        /// <summary>
        /// Replace each occurrence of a stored original with its placeholder. A placeholder already
        /// there is stepped over whole, so text inside one is never replaced.
        /// </summary>
        internal string Hide(string text)
        {
            if (!IsSearched) return text;
            FileAdded();
            bool inJson = Restorers.IsJsonDocument(text);
            Dictionary<char, List<Key>> index = inJson ? _escaped : _plain;
            var output = new StringBuilder();
            int cursor = 0;
            // In a JSON document an original stands inside a string, where a number cannot be, and
            // never starts right after a backslash that starts an escape.
            bool inString = false;
            bool inEscape = false;
            int at = 0;
            while (at < text.Length)
            {
                int length = 1;
                Key? key = index.TryGetValue(text[at], out List<Key>? keys) ? Find(keys, text, at, !inJson || (inString && !inEscape)) : null;
                if (key != null)
                {
                    length = key.Text.Length;
                    if (key.Original)
                    {
                        output.Append(text, cursor, at - cursor).Append(key.Placeholder);
                        cursor = at + length;
                    }
                }
                for (int end = at + length; at < end; at++)
                {
                    if (inEscape) inEscape = false;
                    else if (text[at] == '\\') inEscape = true;
                    else if (text[at] == '"') inString = !inString;
                }
            }
            return cursor == 0 ? text : output.Append(text, cursor, text.Length - cursor).ToString();
        }

        /// <summary>
        /// The longest key that stands at a position, or null. An original must not be cut out of a
        /// longer word or number, and stands only where originals are allowed. All originals that
        /// match at one position begin with the same character, so when one cannot start there, none
        /// can.
        /// </summary>
        private static Key? Find(List<Key> keys, string text, int at, bool allowed)
        {
            int count = CountNotAfter(keys, text, at);
            Key? key = count == 0 ? null : LongestStart(keys[count - 1], text, at);
            if (key == null || !key.Original) return key;
            if (!allowed || (key.WordStart && at > 0 && WordAt(text, at - 1) && !AfterEscape(text, at))) return key.Token;
            return key.WordEnd && WordAt(text, at + key.Text.Length) ? key.Open : key;
        }

        /// <summary>
        /// Whether an ASCII letter, a digit or <c>_</c> stands at a position. Other letters do not
        /// count: Chinese, Japanese, Korean and Thai text puts a value right next to its own words.
        /// </summary>
        private static bool WordAt(string text, int at)
        {
            if (at >= text.Length) return false;
            char c = text[at];
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        }

        /// <summary>How many backslashes stand right before a position.</summary>
        private static int BackslashesBefore(string text, int end)
        {
            int at = end;
            while (at > 0 && text[at - 1] == '\\') at--;
            return end - at;
        }

        /// <summary>
        /// Whether the text before a position ends in a JSON escape such as <c>\n</c> or
        /// <c>\u0020</c>: its backslash has an even number of backslashes before it.
        /// </summary>
        private static bool AfterEscape(string text, int at)
        {
            if ("bfnrt".IndexOf(text[at - 1]) >= 0 && BackslashesBefore(text, at - 1) % 2 == 1) return true;
            return at > 5 && text[at - 5] == 'u' && Json.Hex4(text, at - 4) >= 0 && BackslashesBefore(text, at - 5) % 2 == 1;
        }
    }
}
