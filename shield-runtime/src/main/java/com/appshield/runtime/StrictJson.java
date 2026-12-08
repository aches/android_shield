package com.appshield.runtime;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Small bounded JSON reader so the verifier can also run unchanged in host-side tests. */
final class StrictJson {
    private final String source;
    private int cursor;

    private StrictJson(String source) {
        if (source == null || source.length() > 1024 * 1024) {
            throw new IllegalArgumentException("JSON is missing or exceeds the 1 MiB policy limit");
        }
        this.source = source;
    }

    static Map<String, Object> parseObject(String source) {
        StrictJson parser = new StrictJson(source);
        Object value = parser.readValue(0);
        parser.skipWhitespace();
        if (parser.cursor != source.length()) {
            throw parser.invalid("Trailing JSON content");
        }
        return object(value);
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> object(Object value) {
        if (!(value instanceof Map)) {
            throw new IllegalArgumentException("Expected a JSON object");
        }
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    static List<Object> array(Object value) {
        if (!(value instanceof List)) {
            throw new IllegalArgumentException("Expected a JSON array");
        }
        return (List<Object>) value;
    }

    static void fields(Map<String, Object> object, String... fields) {
        if (object.size() != fields.length || !object.keySet().containsAll(Arrays.asList(fields))) {
            throw new IllegalArgumentException("Missing or unknown JSON fields; expected " + Arrays.toString(fields));
        }
    }

    static String string(Map<String, Object> object, String field) {
        Object value = object.get(field);
        if (!(value instanceof String) || ((String) value).isEmpty()) {
            throw new IllegalArgumentException(field + " must be a nonempty string");
        }
        return (String) value;
    }

    static long integer(Map<String, Object> object, String field) {
        Object value = object.get(field);
        if (!(value instanceof Long)) {
            throw new IllegalArgumentException(field + " must be an integer");
        }
        return (Long) value;
    }

    private Object readValue(int depth) {
        if (depth > 32) {
            throw invalid("JSON nesting exceeds 32 levels");
        }
        skipWhitespace();
        if (cursor == source.length()) {
            throw invalid("Unexpected end of JSON");
        }
        char next = source.charAt(cursor);
        if (next == '{') {
            cursor++;
            Map<String, Object> object = new LinkedHashMap<>();
            skipWhitespace();
            if (consume('}')) {
                return object;
            }
            do {
                skipWhitespace();
                if (cursor == source.length() || source.charAt(cursor) != '"') {
                    throw invalid("Expected object key");
                }
                String key = readString();
                skipWhitespace();
                if (!consume(':') || object.containsKey(key)) {
                    throw invalid("Missing colon or duplicate object key");
                }
                object.put(key, readValue(depth + 1));
                skipWhitespace();
                if (consume('}')) {
                    return object;
                }
            } while (consume(','));
            throw invalid("Expected comma or end of object");
        }
        if (next == '[') {
            cursor++;
            List<Object> array = new ArrayList<>();
            skipWhitespace();
            if (consume(']')) {
                return array;
            }
            do {
                array.add(readValue(depth + 1));
                skipWhitespace();
                if (consume(']')) {
                    return array;
                }
            } while (consume(','));
            throw invalid("Expected comma or end of array");
        }
        if (next == '"') {
            return readString();
        }
        if (source.startsWith("true", cursor)) {
            cursor += 4;
            return Boolean.TRUE;
        }
        if (source.startsWith("false", cursor)) {
            cursor += 5;
            return Boolean.FALSE;
        }
        if (source.startsWith("null", cursor)) {
            cursor += 4;
            return null;
        }
        int start = cursor;
        consume('-');
        if (cursor == source.length()) {
            throw invalid("Incomplete JSON number");
        }
        if (source.charAt(cursor) == '0') {
            cursor++;
        } else {
            int digitStart = cursor;
            while (cursor < source.length() && source.charAt(cursor) >= '0' && source.charAt(cursor) <= '9') {
                cursor++;
            }
            if (digitStart == cursor) {
                throw invalid("Expected a JSON value");
            }
        }
        // Policy fields are integral; rejecting decimal/exponential forms avoids rounding.
        try {
            return Long.parseLong(source.substring(start, cursor));
        } catch (NumberFormatException invalid) {
            throw invalid("JSON integer is out of range");
        }
    }

    private String readString() {
        cursor++;
        StringBuilder decoded = new StringBuilder();
        while (cursor < source.length()) {
            char next = source.charAt(cursor++);
            if (next == '"') {
                return decoded.toString();
            }
            if (next < 32) {
                throw invalid("Unescaped control character");
            }
            if (next != '\\') {
                decoded.append(next);
                continue;
            }
            if (cursor == source.length()) {
                throw invalid("Incomplete JSON escape");
            }
            char escape = source.charAt(cursor++);
            switch (escape) {
                case '"': case '\\': case '/': decoded.append(escape); break;
                case 'b': decoded.append('\b'); break;
                case 'f': decoded.append('\f'); break;
                case 'n': decoded.append('\n'); break;
                case 'r': decoded.append('\r'); break;
                case 't': decoded.append('\t'); break;
                case 'u':
                    if (cursor + 4 > source.length()) {
                        throw invalid("Incomplete Unicode escape");
                    }
                    int unit = 0;
                    for (int i = 0; i < 4; i++) {
                        char hex = source.charAt(cursor++);
                        int digit = Character.digit(hex, 16);
                        if (digit < 0 || hex > 127) {
                            throw invalid("Invalid Unicode escape");
                        }
                        unit = (unit << 4) | digit;
                    }
                    decoded.append((char) unit);
                    break;
                default: throw invalid("Unknown JSON escape");
            }
        }
        throw invalid("Unterminated JSON string");
    }

    private void skipWhitespace() {
        while (cursor < source.length()) {
            char next = source.charAt(cursor);
            if (next != ' ' && next != '\t' && next != '\r' && next != '\n') {
                return;
            }
            cursor++;
        }
    }

    private boolean consume(char expected) {
        if (cursor < source.length() && source.charAt(cursor) == expected) {
            cursor++;
            return true;
        }
        return false;
    }

    private IllegalArgumentException invalid(String message) {
        return new IllegalArgumentException(message + " at JSON offset " + cursor);
    }
}
