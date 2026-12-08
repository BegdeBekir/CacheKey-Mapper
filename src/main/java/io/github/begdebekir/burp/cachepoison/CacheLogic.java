package io.github.begdebekir.burp.cachepoison;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Pure web-cache logic: cache signals, unkeyed inputs and deception paths. */
public final class CacheLogic {
    private CacheLogic() {}

    /** Human-readable cache indicators found in response headers. */
    public static List<String> signals(List<String[]> headers) {
        List<String> out = new ArrayList<>();
        for (String[] h : headers) {
            String n = h[0].toLowerCase(Locale.ROOT);
            String v = h[1].toLowerCase(Locale.ROOT);
            switch (n) {
                case "age", "x-cache", "x-cache-hits", "cf-cache-status", "x-varnish", "x-served-by", "akamai-cache-status",
                     "x-proxy-cache", "x-drupal-cache", "x-fastly-request-id", "x-cache-status", "cdn-cache", "x-rack-cache",
                     "x-litespeed-cache", "x-nginx-cache", "fastly-debug-digest", "x-iinfo", "x-azure-ref", "x-amz-cf-pop" ->
                        out.add(h[0] + ": " + h[1]);
                case "cache-control" -> {
                    if (v.contains("public") || v.contains("s-maxage") || (v.contains("max-age") && !v.contains("max-age=0")))
                        out.add(h[0] + ": " + h[1]);
                }
                case "via" -> out.add(h[0] + ": " + h[1]);
                default -> { }
            }
        }
        return out;
    }

    public static boolean noStore(List<String[]> headers) {
        for (String[] h : headers) {
            if (h[0].equalsIgnoreCase("cache-control")) {
                String v = h[1].toLowerCase(Locale.ROOT);
                if (v.contains("no-store") || v.contains("private")) return true;
            }
        }
        return false;
    }

    public static boolean hit(List<String[]> headers) {
        for (String[] h : headers) {
            String n = h[0].toLowerCase(Locale.ROOT);
            String v = h[1].toLowerCase(Locale.ROOT);
            if ((n.equals("x-cache") || n.equals("cf-cache-status") || n.equals("x-cache-status") || n.equals("akamai-cache-status")
                    || n.equals("x-proxy-cache") || n.equals("x-litespeed-cache") || n.equals("x-nginx-cache")) && v.contains("hit")) return true;
            if (n.equals("age") && v.trim().matches("\\d+") && Long.parseLong(v.trim()) > 0) return true;
        }
        return false;
    }

    public record HeaderProbe(String header, String valueTemplate) {
        public String value(String canary) {
            return valueTemplate.replace("{c}", canary);
        }
    }

    public static final List<HeaderProbe> UNKEYED_HEADERS = List.of(
            new HeaderProbe("X-Forwarded-Host", "{c}.example"),
            new HeaderProbe("X-Host", "{c}.example"),
            new HeaderProbe("X-Forwarded-Server", "{c}.example"),
            new HeaderProbe("X-Original-Host", "{c}.example"),
            new HeaderProbe("X-Forwarded-Scheme", "{c}"),
            new HeaderProbe("X-Forwarded-Proto", "{c}"),
            new HeaderProbe("X-Forwarded-Port", "1{c}"),
            new HeaderProbe("X-Forwarded-Prefix", "/{c}"),
            new HeaderProbe("X-Original-URL", "/{c}"),
            new HeaderProbe("X-Rewrite-URL", "/{c}"),
            new HeaderProbe("Forwarded", "host={c}.example"),
            new HeaderProbe("X-HTTP-Method-Override", "{c}"),
            new HeaderProbe("X-Amz-Website-Redirect-Location", "/{c}"),
            new HeaderProbe("Origin", "https://{c}.example"),
            new HeaderProbe("User-Agent", "Mozilla/5.0 {c}"),
            new HeaderProbe("Accept-Language", "{c}"));

    public static final List<String> UNKEYED_PARAMS = List.of("utm_source", "utm_medium", "utm_campaign", "utm_content", "fbclid", "gclid", "_", "ref");

    /** Marker for the fat-GET technique in {@link #SMUGGLING}; the other entries are excluded parameters used for cloaking. */
    public static final String FAT_GET = "fat GET";

    /** Ways to send a keyed parameter that the cache does not see. */
    public static final List<String> SMUGGLING = List.of(FAT_GET, "utm_content", "utm_source");

    public static String describe(String technique, String param) {
        return FAT_GET.equals(technique) ? "GET body " + param : technique + "=x;" + param;
    }

    /** Path suffixes for web cache deception (static-looking URLs served with dynamic content). */
    public static List<String[]> deceptionPaths(String pathWithoutQuery, String rand) {
        String p = pathWithoutQuery.endsWith("/") && pathWithoutQuery.length() > 1
                ? pathWithoutQuery.substring(0, pathWithoutQuery.length() - 1) : pathWithoutQuery;
        String f = "cp" + rand;
        List<String[]> l = new ArrayList<>();
        l.add(new String[]{"Path segment .css", p + "/" + f + ".css"});
        l.add(new String[]{"Path segment .js", p + "/" + f + ".js"});
        l.add(new String[]{"Path segment .png", p + "/" + f + ".png"});
        l.add(new String[]{"Semicolon delimiter", p + ";" + f + ".css"});
        l.add(new String[]{"Encoded slash", p + "%2f" + f + ".css"});
        l.add(new String[]{"Encoded semicolon", p + "%3b" + f + ".css"});
        l.add(new String[]{"Encoded hash", p + "%23" + f + ".css"});
        l.add(new String[]{"Encoded question mark", p + "%3f" + f + ".css"});
        l.add(new String[]{"Null byte", p + "%00" + f + ".css"});
        l.add(new String[]{"Static directory traversal", "/static/..%2f" + (p.startsWith("/") ? p.substring(1) : p)});
        l.add(new String[]{"Dot segment", p + "/.%2e/" + f + ".css"});
        return l;
    }

    /** Insert or append a query parameter into a path that may already have a query. */
    public static String withParam(String path, String name, String value) {
        return path + (path.contains("?") ? "&" : "?") + name + "=" + value;
    }

    /** A cache-poisoned denial of service technique (CPDoS): a header the cache forwards but the origin rejects. */
    public record CpdosProbe(String label, String header, String value) {}

    /** HTTP header oversize (HHO), meta character (HMC) and method override (HMO) probes. */
    public static List<CpdosProbe> cpdosProbes() {
        return List.of(
                new CpdosProbe("HTTP header oversize (HHO)", "X-Oversized-Header-1", "A".repeat(20_000)),
                new CpdosProbe("HTTP meta character (HMC)", "X-Metachar-Header", "\\n"),
                new CpdosProbe("HTTP method override (HMO)", "X-HTTP-Method-Override", "DELETE"),
                new CpdosProbe("HTTP method override (HMO)", "X-HTTP-Method", "DELETE"),
                new CpdosProbe("HTTP method override (HMO)", "X-Method-Override", "DELETE"),
                new CpdosProbe("Invalid Host port", "X-Forwarded-Port", "abc"),
                new CpdosProbe("Invalid scheme", "X-Forwarded-Scheme", "nothttp"));
    }
}
