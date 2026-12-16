package io.github.begdebekir.burp.cachekeymapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Pure string helpers that build the probe variants: query-parameter edits, path case / trailing-slash variants,
 * Host port variants, header values carrying a unique token, and the cache-buster placements.
 * Everything works on the raw request-target so encodings the user sent are kept byte for byte.
 */
public final class KeyProbes {
    private KeyProbes() {}

    /** Name of the cache-buster parameter / cookie. Probes never touch real entries: each one carries its own value. */
    public static final String BUSTER = "ckmcb";
    /** Name of the extra, unknown query parameter used for the "unknown parameter" dimension. */
    public static final String EXTRA_PARAM = "ckmp";
    /** Name of the cookie used for the Cookie dimension. */
    public static final String COOKIE_NAME = "ckmc";

    /** Where the cache-buster goes. Tried in this order; the first one the cache keys on is used. */
    public enum Buster {
        QUERY("query parameter " + BUSTER),
        COOKIE("cookie " + BUSTER),
        PATH_PARAM("path parameter ;" + BUSTER);

        public final String label;

        Buster(String label) { this.label = label; }
    }

    /** Path part of a request-target (before '?'). */
    public static String pathOf(String target) {
        int q = target.indexOf('?');
        return q < 0 ? target : target.substring(0, q);
    }

    /** Raw query of a request-target (after '?'), "" when none. */
    public static String queryOf(String target) {
        int q = target.indexOf('?');
        return q < 0 ? "" : target.substring(q + 1);
    }

    public static String join(String path, String query) {
        return query == null || query.isEmpty() ? path : path + "?" + query;
    }

    /** Raw query parameters as {name, value} pairs (value null for a bare name). Encodings are kept. */
    public static List<String[]> parseQuery(String query) {
        List<String[]> out = new ArrayList<>();
        if (query == null || query.isEmpty()) return out;
        for (String part : query.split("&", -1)) {
            if (part.isEmpty()) continue;
            int eq = part.indexOf('=');
            out.add(eq < 0 ? new String[]{part, null} : new String[]{part.substring(0, eq), part.substring(eq + 1)});
        }
        return out;
    }

    public static String buildQuery(List<String[]> params) {
        StringBuilder sb = new StringBuilder();
        for (String[] p : params) {
            if (sb.length() > 0) sb.append('&');
            sb.append(p[0]);
            if (p[1] != null) sb.append('=').append(p[1]);
        }
        return sb.toString();
    }

    /** Distinct query parameter names, in order. */
    public static List<String> paramNames(String target) {
        List<String> out = new ArrayList<>();
        for (String[] p : parseQuery(queryOf(target))) if (!out.contains(p[0])) out.add(p[0]);
        return out;
    }

    /** Sets every occurrence of the query parameter to value, or appends it when absent. */
    public static String setParam(String target, String name, String value) {
        List<String[]> ps = parseQuery(queryOf(target));
        boolean found = false;
        for (String[] p : ps) {
            if (p[0].equals(name)) {
                p[1] = value;
                found = true;
            }
        }
        if (!found) ps.add(new String[]{name, value});
        return join(pathOf(target), buildQuery(ps));
    }

    /** Removes the query string entirely. */
    public static String withoutQuery(String target) {
        return pathOf(target);
    }

    /** Swaps the case of every letter in the path (not the query); percent-escapes are left alone. */
    public static String toggleCase(String target) {
        String path = pathOf(target);
        StringBuilder sb = new StringBuilder(path.length());
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == '%' && i + 2 < path.length()) {
                sb.append(path, i, i + 3);
                i += 2;
            } else if (Character.isUpperCase(c)) {
                sb.append(Character.toLowerCase(c));
            } else if (Character.isLowerCase(c)) {
                sb.append(Character.toUpperCase(c));
            } else {
                sb.append(c);
            }
        }
        return join(sb.toString(), queryOf(target));
    }

    /** True when the path has a letter whose case can be swapped (outside percent-escapes). */
    public static boolean hasLetters(String target) {
        return !toggleCase(target).equals(target);
    }

    /** "/a/b" ⇄ "/a/b/"; null for the root path, where no variant exists. */
    public static String toggleSlash(String target) {
        String path = pathOf(target);
        if (path.isEmpty() || path.equals("/")) return null;
        String p = path.endsWith("/") ? path.substring(0, path.length() - 1) : path + "/";
        return join(p, queryOf(target));
    }

    /** Host header value without its port (IPv6 literals keep their brackets). */
    public static String hostName(String hostHeader) {
        String h = hostHeader == null ? "" : hostHeader.trim();
        if (h.startsWith("[")) {
            int end = h.indexOf(']');
            return end < 0 ? h : h.substring(0, end + 1);
        }
        int c = h.lastIndexOf(':');
        return c < 0 ? h : h.substring(0, c);
    }

    /** Explicit port of a Host header value, or -1. */
    public static int hostPort(String hostHeader) {
        String h = hostHeader == null ? "" : hostHeader.trim();
        int start = h.startsWith("[") ? h.indexOf(']') : 0;
        int c = h.indexOf(':', Math.max(start, 0));
        if (c < 0) return -1;
        try {
            return Integer.parseInt(h.substring(c + 1));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** Host header value with the given explicit port. */
    public static String withPort(String hostHeader, int port) {
        return hostName(hostHeader) + ":" + port;
    }

    /** A port different from the Host header's own (and from 80/443), deterministic per seed. */
    public static int otherPort(String hostHeader, int seed) {
        int own = hostPort(hostHeader);
        int p = 10000 + Math.floorMod(seed, 50000);
        return p == own ? p + 1 : p;
    }

    /** Inserts ";name=value" at the end of the path, before the query. */
    public static String withPathParam(String target, String name, String value) {
        return join(pathOf(target) + ";" + name + "=" + value, queryOf(target));
    }

    /** Adds the cookie to an existing Cookie header value (null / blank = no cookies yet). */
    public static String withCookie(String cookieHeader, String name, String value) {
        String c = cookieHeader == null ? "" : cookieHeader.trim();
        return c.isEmpty() ? name + "=" + value : c + "; " + name + "=" + value;
    }

    /**
     * Value of a header for one side of a header-dimension probe. For headers that may be reflected the token is
     * embedded so a cached copy that carries the other side's value can be recognised; Accept-Encoding uses two
     * real encodings because caches normalise unknown ones.
     */
    public static String headerValue(String header, String token, String original, boolean sideA) {
        String n = header.toLowerCase(Locale.ROOT);
        switch (n) {
            case "accept-encoding":
                return sideA ? "identity" : "gzip, deflate";
            case "accept-language":
                return "en-" + token;
            case "origin":
                return "https://" + token + ".example";
            case "user-agent":
                return "Mozilla/5.0 (compatible; " + token + ")";
            case "cookie":
                return withCookie(original, COOKIE_NAME, token);
            default:
                return token;
        }
    }

    /** Whether the token is meaningful for reflection checks in this header (not for Accept-Encoding). */
    public static boolean headerReflectable(String header) {
        return !header.equalsIgnoreCase("accept-encoding");
    }

    /** Parses "Accept-Encoding, Origin" into distinct, trimmed header names. */
    public static List<String> headerList(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        for (String p : text.split("[,\\n]")) {
            String t = p.trim();
            if (t.isEmpty() || !t.matches("[A-Za-z0-9-]+")) continue;
            boolean dup = false;
            for (String o : out) if (o.equalsIgnoreCase(t)) dup = true;
            if (!dup && !t.equalsIgnoreCase("host")) out.add(t);
        }
        return out;
    }

    /** Entries of the header list that will be ignored, with the reason (empty when all are usable). */
    public static List<String> headerProblems(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        for (String p : text.split("[,\\n]")) {
            String t = p.trim();
            if (t.isEmpty()) continue;
            if (!t.matches("[A-Za-z0-9-]+")) out.add("\"" + t + "\" is not a header name");
            else if (t.equalsIgnoreCase("host")) out.add("Host is never tested (it is always part of the key)");
        }
        return out;
    }

    /** Entries of the TTL list that will be ignored, with the reason (empty when all are usable). */
    public static List<String> waitProblems(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        int last = 0, n = 0;
        for (String p : text.split("[,\\s]+")) {
            String t = p.trim();
            if (t.isEmpty()) continue;
            int v;
            try {
                v = Integer.parseInt(t);
            } catch (NumberFormatException e) {
                out.add("\"" + t + "\" is not a number of seconds");
                continue;
            }
            if (v <= 0 || v > 3600) out.add(v + " is outside 1-3600 s");
            else if (v <= last) out.add(v + " is not larger than the previous wait");
            else if (++n > 6) out.add(v + ": at most 6 waits are used");
            else last = v;
        }
        return out;
    }

    /** Parses "5, 30, 120" into increasing positive waits in seconds (at most 6). */
    public static int[] waits(String text) {
        List<Integer> l = new ArrayList<>();
        if (text != null) {
            for (String p : text.split("[,\\s]+")) {
                try {
                    int v = Integer.parseInt(p.trim());
                    if (v > 0 && v <= 3600 && (l.isEmpty() || v > l.get(l.size() - 1))) l.add(v);
                } catch (NumberFormatException ignored) {
                    // skip
                }
                if (l.size() >= 6) break;
            }
        }
        int[] out = new int[l.size()];
        for (int i = 0; i < out.length; i++) out[i] = l.get(i);
        return out;
    }

    /** Sibling paths with static extensions and delimiters: {label, request-target}. Each carries a unique name. */
    public static List<String[]> siblings(String target, String token) {
        String path = pathOf(target);
        String base = path.length() > 1 && path.endsWith("/") ? path.substring(0, path.length() - 1) : path;
        if (base.equals("/")) base = "";
        String q = queryOf(target);
        String f = token;
        List<String[]> out = new ArrayList<>();
        out.add(new String[]{"Static extension /*.css", join(base + "/" + f + ".css", q)});
        out.add(new String[]{"Static extension /*.js", join(base + "/" + f + ".js", q)});
        out.add(new String[]{"Static extension /*.png", join(base + "/" + f + ".png", q)});
        out.add(new String[]{"Delimiter ;*.css", join(base + ";" + f + ".css", q)});
        out.add(new String[]{"Encoded slash %2f*.css", join(base + "%2f" + f + ".css", q)});
        return out;
    }
}
