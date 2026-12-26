package io.github.flarecollection.redact;

import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableSet;
import java.util.Set;
import java.util.TreeSet;

/**
 * A reversible redactor. Each secret is swapped for a stable placeholder and the
 * mapping is remembered, so you can send the redacted text to a model and put the
 * originals back into its answer. The same value always maps to the same
 * placeholder within one vault, so references survive the round trip.
 *
 * <p>A value the vault holds is also hidden where no detector would recognise it:
 * after {@code password: hunter2xyz}, a later {@code I set it to hunter2xyz} is
 * covered as well. That takes an exact match of 8 characters or more, or of 6 or 7
 * that are not all letters. Numbers and map keys stay as they are.
 *
 * <p>A vault is thread-safe. It holds the originals in memory: keep it for one
 * conversation (see {@link Session}) and let it go.
 */
public final class Vault {
    /**
     * Map keys under which the APIs of model providers read a fixed word. A
     * password that is such a word ({@code assistant}, {@code required}) must not
     * replace it, or the provider rejects the request (SPEC section 11).
     */
    private static final Set<String> FIXED_WORDS = Set.of("role", "type", "status", "tool_choice", "truncation");

    private final Policy policy;
    private final VaultOptions vaultOptions;
    private final Map<String, String> byValue = new HashMap<>();
    private final Map<String, String> byPlaceholder = new LinkedHashMap<>();
    private final Map<String, Integer> counts = new HashMap<>();
    private final KnownValues known = new KnownValues();
    /**
     * How long the placeholders are, longest first, by the character they start
     * with, and the characters they end with: enough to skip nearly every other
     * text.
     */
    private final Map<Character, NavigableSet<Integer>> lengths = new HashMap<>();
    private final Set<Character> ends = new HashSet<>();

    Vault(Policy policy, VaultOptions vaultOptions) {
        this.policy = policy;
        this.vaultOptions = vaultOptions == null ? VaultOptions.defaults() : vaultOptions;
    }

    /**
     * @param options what to redact
     * @return a vault with opaque placeholders
     */
    public static Vault create(RedactOptions options) {
        return Policy.compile(options).vault();
    }

    /**
     * @param options what to redact
     * @param vaultOptions how placeholders are minted
     * @return the vault
     */
    public static Vault create(RedactOptions options, VaultOptions vaultOptions) {
        return Policy.compile(options).vault(vaultOptions);
    }

    /** @return the policy this vault redacts with */
    public Policy policy() {
        return policy;
    }

    /**
     * What a captured value becomes. Text that went through this vault before can
     * hold its placeholders: those stay, and only what stands around them is
     * stored. The value is split before anything of it is stored, so a placeholder
     * minted here is not taken for text that reads like it.
     */
    private String mint(String captured, String detectorId) {
        List<String> parts = splitAtPlaceholders(captured);
        if (parts.size() == 1) {
            return mintPart(captured, detectorId);
        }
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < parts.size(); i++) {
            String part = parts.get(i);
            out.append(i % 2 == 0 && !part.isEmpty() ? mintPart(part, detectorId) : part);
        }
        return out.toString();
    }

    /** Every second part, from the second on, is a placeholder; the parts around them can be empty. */
    private List<String> splitAtPlaceholders(String text) {
        List<String> parts = new ArrayList<>();
        int cursor = 0;
        int at = 0;
        while (at < text.length()) {
            int end = placeholderEnd(text, at);
            if (end < 0) {
                at++;
                continue;
            }
            parts.add(text.substring(cursor, at));
            parts.add(text.substring(at, end));
            cursor = end;
            at = end;
        }
        parts.add(text.substring(cursor));
        return parts;
    }

    /** Where the longest placeholder that stands at {@code at} ends, or -1. */
    private int placeholderEnd(String text, int at) {
        for (int length : lengths.getOrDefault(text.charAt(at), Collections.emptyNavigableSet())) {
            int end = at + length;
            if (end <= text.length() && ends.contains(text.charAt(end - 1))
                    && byPlaceholder.containsKey(text.substring(at, end))) {
                return end;
            }
        }
        return -1;
    }

    private String mintPart(String value, String detectorId) {
        String existing = byValue.get(value);
        if (existing != null) {
            return existing;
        }
        int index = counts.merge(detectorId, 1, Integer::sum);
        String placeholder = vaultOptions.placeholder.apply(detectorId, index);
        String collision = byPlaceholder.get(placeholder);
        if (collision != null && !collision.equals(value)) {
            throw new FlareRedactException("the placeholder generator produced a duplicate token for " + detectorId);
        }
        byValue.put(value, placeholder);
        byPlaceholder.put(placeholder, value);
        known.add(placeholder, value);
        if (!placeholder.isEmpty()) {
            lengths.computeIfAbsent(placeholder.charAt(0), first -> new TreeSet<>(Collections.reverseOrder()))
                .add(placeholder.length());
            ends.add(placeholder.charAt(placeholder.length() - 1));
        }
        return placeholder;
    }

    /**
     * Replace every secret in {@code text} with a stable placeholder. A value
     * found inside a JSON document is stored decoded, so restoring it into JSON
     * escapes it exactly once and restoring it into prose gives the value.
     *
     * @param text the text
     * @return the text with placeholders
     */
    public synchronized String redactString(String text) {
        return text == null ? null : hideKnown(redactText(text));
    }

    /**
     * Replace the values the vault holds, also those found later in the same
     * input. Looks for nothing new.
     */
    private String hideKnown(String text) {
        return known.hide(text);
    }

    private String redactText(String text) {
        int[] json = {-1};
        return policy.rewrite(text, hit -> {
            if (json[0] < 0) {
                json[0] = Restorers.isJsonDocument(text) ? 1 : 0;
            }
            // Only the secret becomes a placeholder; a key name, scheme or quotes
            // around it stay, so DB_PASSWORD=... keeps its name (SPEC section 11).
            String[] kept = hit.detector.kept(hit.value);
            String prefix = kept == null ? "" : kept[0];
            String suffix = kept == null ? "" : kept[1];
            String value = hit.value.substring(prefix.length(), hit.value.length() - suffix.length());
            if (json[0] == 1) {
                String decoded = Restorers.decodeJsonStringContent(value);
                if (decoded != null) {
                    value = decoded;
                }
            }
            return prefix + mint(value, hit.detector.id) + suffix;
        });
    }

    /**
     * Replace every secret reachable from {@code value} with a stable placeholder,
     * preserving its shape (see {@link Policy#redact(Object)}). Every string and
     * number under a sensitive key gets one; a number restores as its text.
     *
     * @param value a string, map, collection, array or scalar
     * @return the redacted copy
     */
    public synchronized Object redact(Object value) {
        Object out = new Policy.Walker(this::redactText, policy::isSensitiveKey,
            text -> policy.allows(text) ? null : mint(text, Detector.SENSITIVE_KEY.id)).walk(value, 0);
        if (!known.isSearched()) {
            return out;
        }
        return new Policy.Walker(this::hideKnown,
            (key, text) -> FIXED_WORDS.contains(key) && byValue.containsKey(text)).walk(out, 0);
    }

    /** @return placeholder, original pairs in the order they were minted */
    public synchronized List<Map.Entry<String, String>> entries() {
        List<Map.Entry<String, String>> out = new ArrayList<>(byPlaceholder.size());
        for (Map.Entry<String, String> entry : byPlaceholder.entrySet()) {
            out.add(new AbstractMap.SimpleImmutableEntry<>(entry.getKey(), entry.getValue()));
        }
        return out;
    }

    /** @return the number of distinct values replaced so far */
    public synchronized int size() {
        return byPlaceholder.size();
    }

    /**
     * Put the originals back into {@code text}. When the text is a JSON object or
     * array, the originals go in JSON-escaped.
     *
     * @param text text that may hold placeholders
     * @return the restored text
     */
    public String restoreString(String text) {
        return Restorers.jsonAware(entries()).apply(text);
    }

    /**
     * Put the originals back into any supported value.
     *
     * @param value a string, map, collection, array or scalar
     * @return the restored copy
     */
    public Object restore(Object value) {
        return new Policy.Walker(Restorers.jsonAware(entries()), null, null).walk(value, 0);
    }

    /** @return a restorer for streamed output, safe across chunk boundaries */
    public StreamRestorer stream() {
        return new StreamRestorer(entries());
    }

    /** @return a stream restorer for output that is JSON, such as tool-call arguments */
    public StreamRestorer streamJson() {
        return new StreamRestorer(Restorers.escapeForJson(entries()));
    }
}
