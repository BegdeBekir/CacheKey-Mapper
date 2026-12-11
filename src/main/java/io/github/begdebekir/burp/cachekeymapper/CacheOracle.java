package io.github.begdebekir.burp.cachekeymapper;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure cache-state oracle: decides whether a response was served from a cache (HIT) or from the origin (MISS).
 *
 * <p>Explicit cache-status headers ({@code X-Cache}, {@code CF-Cache-Status}, {@code Cache-Status}, …) give the
 * strongest signal. When only {@code Age} is present it is used (an {@code Age} above zero means the copy was
 * stored earlier). When a cache emits no headers at all, a fallback compares a dynamic page's body (an identical
 * body for two requests to a page whose content changes per request means a stored copy) or, for static pages,
 * response time. The fallbacks are marked LOW confidence.</p>
 */
public final class CacheOracle {
    private CacheOracle() {}

    /** Cache state of one response. NONE = the oracle cannot tell. */
    public enum State { HIT, MISS, NONE }

    /** How HIT/MISS is decided for an endpoint, with the confidence that goes with it. */
    public enum Mode {
        HEADER("cache-status header", "HIGH"),
        AGE("Age header", "MEDIUM"),
        BODY("identical dynamic body (no cache headers)", "LOW"),
        TIMING("response time (no cache headers)", "LOW");

        public final String label;
        public final String confidence;

        Mode(String label, String confidence) {
            this.label = label;
            this.confidence = confidence;
        }

        public boolean low() { return this == BODY || this == TIMING; }
    }

    /** Headers whose value states HIT / MISS directly. */
    static final Set<String> STATUS_HEADERS = Set.of(
            "x-cache", "cf-cache-status", "x-cache-status", "cache-status", "akamai-cache-status", "x-proxy-cache",
            "x-litespeed-cache", "x-nginx-cache", "x-drupal-cache", "x-rack-cache", "cdn-cache", "x-cdn-cache",
            "x-varnish-cache", "x-vercel-cache", "x-nf-cache-status", "x-sucuri-cache", "x-cache-lookup",
            "x-fastcgi-cache", "x-wp-cache", "x-cache-remote");

    private static final Set<String> HIT_TOKENS = Set.of("stale", "updating", "revalidated", "fresh");
    private static final Set<String> MISS_TOKENS = Set.of(
            "miss", "expired", "bypass", "dynamic", "pass", "uncacheable", "fwd", "store", "invalid", "ignored");

    /** HIT / MISS from explicit cache-status headers, NONE when there is none. Any layer reporting a hit wins. */
    public static State headerState(List<String[]> headers) {
        boolean hit = false, miss = false;
        for (String[] h : headers) {
            String n = h[0].toLowerCase(Locale.ROOT).trim();
            String v = h[1].toLowerCase(Locale.ROOT).trim();
            if (STATUS_HEADERS.contains(n)) {
                for (String tok : v.split("[\\s,;=]+")) {
                    if (tok.isEmpty()) continue;
                    if (tok.contains("hit") || HIT_TOKENS.contains(tok)) hit = true;
                    else if (tok.contains("miss") || MISS_TOKENS.contains(tok)) miss = true;
                }
            } else if (n.equals("x-cache-hits")) {
                for (String part : v.split(",")) {
                    try {
                        if (Long.parseLong(part.trim()) > 0) hit = true; else miss = true;
                    } catch (NumberFormatException ignored) {
                        // not a number
                    }
                }
            }
        }
        return hit ? State.HIT : miss ? State.MISS : State.NONE;
    }

    /** The {@code Age} header in seconds, or -1 when absent / not a number. */
    public static long age(List<String[]> headers) {
        for (String[] h : headers) {
            if (h[0].trim().equalsIgnoreCase("age")) {
                try {
                    return Long.parseLong(h[1].trim());
                } catch (NumberFormatException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    /** HIT when Age is above zero, MISS when it is 0, NONE when absent. */
    public static State ageState(List<String[]> headers) {
        long a = age(headers);
        return a > 0 ? State.HIT : a == 0 ? State.MISS : State.NONE;
    }

    /** The oracle a first response allows: HEADER, AGE, or null (no cache headers — a fallback must be chosen). */
    public static Mode headerMode(List<String[]> headers) {
        if (headerState(headers) != State.NONE) return Mode.HEADER;
        if (age(headers) >= 0) return Mode.AGE;
        return null;
    }

    /** State of a response in a header-based mode. A response without the status header was not served from cache. */
    public static State stateFor(Mode mode, List<String[]> headers) {
        State s = mode == Mode.AGE ? ageState(headers) : headerState(headers);
        return s == State.NONE ? State.MISS : s;
    }

    /** Body fallback: the same bytes as the primed response means the stored copy was served. */
    public static State bodyState(String primeBody, String body) {
        if (primeBody == null || body == null) return State.NONE;
        return primeBody.equals(body) ? State.HIT : State.MISS;
    }

    /** Timing fallback: a response at least twice as fast as the (slow enough) primed one counts as a HIT. */
    public static State timingState(long primeMillis, long millis) {
        if (primeMillis < 20 || millis < 0) return State.NONE;
        return millis * 2 < primeMillis ? State.HIT : State.MISS;
    }

    /**
     * Picks the fallback oracle from three requests sent without cache headers: r1 and r2 with the same cache-buster,
     * r3 with another. Returns BODY when the page is dynamic (r1 and r3 differ even after removing the busters) and r2
     * repeats r1 exactly; TIMING when the page is static but r2 is much faster than r1 and r3; otherwise null.
     */
    public static Mode fallbackMode(String b1, String b2, String b3, String buster1, String buster2,
                                    long ms1, long ms2, long ms3) {
        boolean dynamic = !normalize(b1, List.of(buster1)).equals(normalize(b3, List.of(buster2)));
        if (dynamic) return b1.equals(b2) ? Mode.BODY : null;
        long slowest = Math.min(ms1, ms3);
        return timingState(slowest, ms2) == State.HIT ? Mode.TIMING : null;
    }

    /** Replaces every token with a placeholder so responses that only echo different cache-busters compare equal. */
    public static String normalize(String body, Collection<String> tokens) {
        String out = body == null ? "" : body;
        for (String t : tokens) if (t != null && !t.isEmpty()) out = out.replace(t, "§");
        return out;
    }

    /** Declared shared-cache lifetime in seconds: {@code s-maxage}, else {@code max-age}; -1 when not declared. */
    public static long declaredTtl(List<String[]> headers) {
        long max = -1, smax = -1;
        for (String[] h : headers) {
            if (!h[0].trim().equalsIgnoreCase("cache-control")) continue;
            for (String part : h[1].toLowerCase(Locale.ROOT).split(",")) {
                String p = part.trim();
                try {
                    if (p.startsWith("s-maxage=")) smax = Long.parseLong(unquote(p.substring(9)));
                    else if (p.startsWith("max-age=")) max = Long.parseLong(unquote(p.substring(8)));
                } catch (NumberFormatException ignored) {
                    // malformed directive
                }
            }
        }
        return smax >= 0 ? smax : max;
    }

    private static String unquote(String s) {
        return s.replace("\"", "").trim();
    }

    /** Cache-Control forbids shared caching (no-store or private). */
    public static boolean noStore(List<String[]> headers) {
        for (String[] h : headers) {
            if (h[0].trim().equalsIgnoreCase("cache-control")) {
                String v = h[1].toLowerCase(Locale.ROOT);
                if (v.contains("no-store") || v.contains("private")) return true;
            }
        }
        return false;
    }

    /** The {@code Vary} header names, lower-case. */
    public static List<String> vary(List<String[]> headers) {
        List<String> out = new ArrayList<>();
        for (String[] h : headers) {
            if (!h[0].trim().equalsIgnoreCase("vary")) continue;
            for (String p : h[1].split(",")) if (!p.isBlank()) out.add(p.trim().toLowerCase(Locale.ROOT));
        }
        return out;
    }

    /** Human-readable cache indicators found in response headers. */
    public static List<String> signals(List<String[]> headers) {
        List<String> out = new ArrayList<>();
        for (String[] h : headers) {
            String n = h[0].toLowerCase(Locale.ROOT).trim();
            if (STATUS_HEADERS.contains(n) || n.equals("age") || n.equals("x-cache-hits") || n.equals("via")
                    || n.equals("x-varnish") || n.equals("x-served-by") || n.equals("vary")) {
                out.add(h[0] + ": " + h[1]);
            } else if (n.equals("cache-control")) {
                out.add(h[0] + ": " + h[1]);
            }
        }
        return out;
    }
}
