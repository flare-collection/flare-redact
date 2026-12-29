using System;
using System.Collections.Generic;
using System.Text;

namespace FlareRedact
{
    /// <summary>
    /// JSON held in text: a log line, a request body, a file. A mask is not a JSON number, so
    /// where one takes the place of a number it needs quotes, or the text around it stops being
    /// JSON (SPEC section 7).
    /// </summary>
    internal static class JsonText
    {
        /// <summary>No JSON number worth masking is longer; it bounds the look back from each finding.</summary>
        private const int LongestNumber = 64;

        private static bool IsSpace(char c) => c == ' ' || c == '\t' || c == '\n' || c == '\r';

        private static bool IsDigit(char c) => c >= '0' && c <= '9';

        private static bool IsNumberChar(char c) =>
            IsDigit(c) || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E';

        private static bool Is(string text, int at, char c) => at >= 0 && at < text.Length && text[at] == c;

        private static int SkipDigits(string text, int at)
        {
            while (at < text.Length && IsDigit(text[at])) at++;
            return at;
        }

        /// <summary>Where the number that starts at <paramref name="start"/> ends, or that position when none does.</summary>
        private static int NumberEnd(string text, int start)
        {
            int digits = Is(text, start, '-') ? start + 1 : start;
            int end = SkipDigits(text, digits);
            if (end == digits) return start;
            if (Is(text, end, '.'))
            {
                int fraction = SkipDigits(text, end + 1);
                if (fraction > end + 1) end = fraction;
            }
            if (Is(text, end, 'e') || Is(text, end, 'E'))
            {
                digits = Is(text, end + 1, '+') || Is(text, end + 1, '-') ? end + 2 : end + 1;
                int exponent = SkipDigits(text, digits);
                if (exponent > digits) end = exponent;
            }
            return end;
        }

        /// <summary>Whether a text can stand in JSON without quotes, as a surrogate number can.</summary>
        private static bool IsNumber(string text)
        {
            int first = Is(text, 0, '-') ? 1 : 0;
            bool leadingZero = Is(text, first, '0') && first + 1 < text.Length && IsDigit(text[first + 1]);
            return text.Length > 0 && !leadingZero && NumberEnd(text, 0) == text.Length;
        }

        /// <summary>
        /// The bare number that holds a position, when it is the value of a JSON member
        /// (<c>"pan": 4111</c> before a comma or a closing bracket) or the first element of an
        /// array that is. With <paramref name="arrays"/>, any array element counts, when the
        /// position is in one.
        /// </summary>
        private static (int Start, int End, string Quote)? NumberAt(string text, int at, ArrayPositions? arrays)
        {
            int start = at;
            while (start > 0 && IsNumberChar(text[start - 1]))
            {
                if (at - start >= LongestNumber) return null;
                start--;
            }
            int end = NumberEnd(text, start);
            if (end <= at) return null;
            int next = end;
            while (next < text.Length && IsSpace(text[next])) next++;
            if (!Is(text, next, ',') && !Is(text, next, '}') && !Is(text, next, ']')) return null;

            int before = start - 1;
            while (before >= 0 && IsSpace(text[before])) before--;
            bool inList = Is(text, before, '[') || Is(text, before, ',');
            while (before >= 0 && (text[before] == '[' || IsSpace(text[before]))) before--;
            if (Is(text, before, ':'))
            {
                before--;
                while (before >= 0 && IsSpace(text[before])) before--;
                if (!Is(text, before, '"')) return null;
                if (!Is(text, before - 1, '\\')) return (start, end, "\"");
                if (Is(text, before - 2, '\\')) return null;
                return (start, end, "\\\"");
            }
            if (inList && arrays != null && arrays.Holds(start)) return (start, end, "\"");
            return null;
        }

        /// <summary>
        /// Whether a position is outside the strings of a text that is a JSON document. Ask from
        /// left to right; the text is parsed at most once, and only when a number after <c>[</c>
        /// or a comma was found.
        /// </summary>
        private sealed class ArrayPositions
        {
            private readonly string _text;
            private bool? _document;
            private int _scanned;
            private bool _inString;

            internal ArrayPositions(string text) => _text = text;

            internal bool Holds(int start)
            {
                _document ??= Restorers.IsJsonDocument(_text);
                if (_document == false) return false;
                for (; _scanned < start; _scanned++)
                {
                    if (_text[_scanned] == '"') _inString = !_inString;
                    else if (_inString && _text[_scanned] == '\\') _scanned++;
                }
                return !_inString;
            }
        }

        /// <summary>
        /// An unquoted value runs up to white space, a quote or a comma, so in
        /// <c>{"password":12345678}</c> it takes the bracket along. Where what comes before the
        /// brackets is the number of a JSON member, the finding ends with it.
        /// </summary>
        internal static int EndOfNumber(string text, int start, int end, Detector detector)
        {
            // JSON inside a string: the quote that closes the string came along too.
            int brackets = text[end - 1] == '"' ? end - 1 : end;
            int cut = brackets;
            while (cut > start && (text[cut - 1] == '}' || text[cut - 1] == ']')) cut--;
            if (cut == brackets) return end;
            var kept = detector.Kept(text.Substring(start, cut - start));
            if (kept == null) return end;
            int at = start + kept.Value.Prefix.Length;
            var number = NumberAt(text, at, null);
            return number != null && number.Value.Start == at && number.Value.End == cut ? cut : end;
        }

        /// <summary>
        /// The text with every hit replaced. A mask in place of a bare number would break the
        /// JSON around it, so it becomes a string, sign and fraction included.
        /// </summary>
        internal static string Mask(string text, List<Policy.Hit> hits, Func<Policy.Hit, string> replacement)
        {
            var arrays = new ArrayPositions(text);
            var output = new StringBuilder(text.Length + 16);
            int cursor = 0;
            for (int i = 0; i < hits.Count; i++)
            {
                Policy.Hit hit = hits[i];
                string replaced = replacement(hit) ?? "";
                // Findings that end in anything but a digit are no number.
                if (IsDigit(text[hit.End - 1]))
                {
                    string prefix = hit.Detector.Kept(hit.Value)?.Prefix ?? "";
                    int at = hit.Start + prefix.Length;
                    int next = i + 1 < hits.Count ? hits[i + 1].Start : text.Length;
                    var number = replaced.StartsWith(prefix, StringComparison.Ordinal) ? NumberAt(text, at, arrays) : null;
                    if (number is (int from, int to, string mark) && cursor <= from && hit.End <= to && to <= next)
                    {
                        string value = text.Substring(from, at - from) + replaced.Substring(prefix.Length)
                            + text.Substring(hit.End, to - hit.End);
                        string quote = IsNumber(value) ? "" : mark;
                        output.Append(text, cursor, Math.Min(hit.Start, from) - cursor);
                        output.Append(prefix).Append(quote).Append(value).Append(quote);
                        cursor = to;
                        continue;
                    }
                }
                output.Append(text, cursor, hit.Start - cursor);
                output.Append(replaced);
                cursor = hit.End;
            }
            return output.Append(text, cursor, text.Length - cursor).ToString();
        }
    }
}
