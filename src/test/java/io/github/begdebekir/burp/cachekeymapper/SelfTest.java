package io.github.begdebekir.burp.cachekeymapper;

import io.github.begdebekir.burp.cachekeymapper.CacheOracle.Mode;
import io.github.begdebekir.burp.cachekeymapper.CacheOracle.State;
import io.github.begdebekir.burp.cachekeymapper.Profile.Dim;
import io.github.begdebekir.burp.cachekeymapper.Profile.Key;
import io.github.begdebekir.burp.test.T;

import java.util.Arrays;
import java.util.List;

/** Offline unit tests of the pure logic: cache-state oracle, probe builders, dimension verdicts, TTL and summary. */
public final class SelfTest {

    static List<String[]> h(String... kv) {
        List<String[]> l = new java.util.ArrayList<>();
        for (int i = 0; i + 1 < kv.length; i += 2) l.add(new String[]{kv[i], kv[i + 1]});
        return l;
    }

    public static void main(String[] args) {
        // ---- explicit cache-status headers
        T.eq("X-Cache HIT", State.HIT, CacheOracle.headerState(h("X-Cache", "HIT")));
        T.eq("X-Cache MISS", State.MISS, CacheOracle.headerState(h("X-Cache", "MISS")));
        T.eq("CloudFront Hit from cloudfront", State.HIT, CacheOracle.headerState(h("X-Cache", "Hit from cloudfront")));
        T.eq("CloudFront RefreshHit", State.HIT, CacheOracle.headerState(h("X-Cache", "RefreshHit from cloudfront")));
        T.eq("CloudFront Miss from cloudfront", State.MISS, CacheOracle.headerState(h("X-Cache", "Miss from cloudfront")));
        T.eq("Fastly two layers MISS, HIT = HIT", State.HIT, CacheOracle.headerState(h("X-Cache", "MISS, HIT")));
        T.eq("CF-Cache-Status DYNAMIC = MISS", State.MISS, CacheOracle.headerState(h("CF-Cache-Status", "DYNAMIC")));
        T.eq("CF-Cache-Status EXPIRED = MISS", State.MISS, CacheOracle.headerState(h("CF-Cache-Status", "EXPIRED")));
        T.eq("CF-Cache-Status STALE = HIT", State.HIT, CacheOracle.headerState(h("cf-cache-status", "STALE")));
        T.eq("RFC 9211 Cache-Status hit", State.HIT, CacheOracle.headerState(h("Cache-Status", "ExampleCache; hit; ttl=30")));
        T.eq("RFC 9211 Cache-Status fwd=uri-miss", State.MISS, CacheOracle.headerState(h("Cache-Status", "ExampleCache; fwd=uri-miss")));
        T.eq("X-Cache-Hits 0 = MISS", State.MISS, CacheOracle.headerState(h("X-Cache-Hits", "0")));
        T.eq("X-Cache-Hits 0, 3 = HIT", State.HIT, CacheOracle.headerState(h("X-Cache-Hits", "0, 3")));
        T.eq("no cache header = NONE", State.NONE, CacheOracle.headerState(h("Content-Type", "text/html")));
        T.eq("Via alone is not a state", State.NONE, CacheOracle.headerState(h("Via", "1.1 varnish")));

        // ---- Age oracle and mode choice
        T.eq("Age parsed", 12L, CacheOracle.age(h("Age", "12")));
        T.eq("Age absent", -1L, CacheOracle.age(h("X", "y")));
        T.eq("Age > 0 = HIT", State.HIT, CacheOracle.ageState(h("Age", "3")));
        T.eq("Age 0 = MISS", State.MISS, CacheOracle.ageState(h("Age", "0")));
        T.eq("status header wins mode", Mode.HEADER, CacheOracle.headerMode(h("Age", "3", "X-Cache", "HIT")));
        T.eq("Age-only mode", Mode.AGE, CacheOracle.headerMode(h("Age", "0")));
        T.eq("no headers: fallback needed", null, CacheOracle.headerMode(h("Server", "x")));
        T.eq("missing status header in header mode = MISS", State.MISS, CacheOracle.stateFor(Mode.HEADER, h("Server", "x")));
        T.check("low-confidence modes", Mode.BODY.low() && Mode.TIMING.low() && !Mode.HEADER.low() && !Mode.AGE.low());
        T.eq("fallback confidence is LOW", "LOW", Mode.BODY.confidence);

        // ---- body / timing fallbacks
        T.eq("identical body = HIT", State.HIT, CacheOracle.bodyState("a n=1", "a n=1"));
        T.eq("different body = MISS", State.MISS, CacheOracle.bodyState("a n=1", "a n=2"));
        T.eq("fast response = HIT", State.HIT, CacheOracle.timingState(300, 20));
        T.eq("similar time = MISS", State.MISS, CacheOracle.timingState(300, 250));
        T.eq("too fast to judge = NONE", State.NONE, CacheOracle.timingState(5, 1));
        T.eq("dynamic page repeated exactly -> BODY",
                Mode.BODY, CacheOracle.fallbackMode("p n=1 cb=v1", "p n=1 cb=v1", "p n=2 cb=v2", "v1", "v2", 50, 50, 50));
        T.eq("dynamic page not repeated -> not cached",
                null, CacheOracle.fallbackMode("p n=1", "p n=2", "p n=3", "v1", "v2", 50, 50, 50));
        T.eq("static page echoing only the buster is not dynamic; timing decides",
                Mode.TIMING, CacheOracle.fallbackMode("p cb=v1", "p cb=v1", "p cb=v2", "v1", "v2", 400, 10, 380));
        T.eq("static page, no timing gap -> nothing", null,
                CacheOracle.fallbackMode("p", "p", "p", "v1", "v2", 40, 39, 41));
        T.eq("normalize replaces tokens", "x § y §", CacheOracle.normalize("x ab y cd", List.of("ab", "cd")));

        // ---- declared TTL, no-store, Vary
        T.eq("max-age", 60L, CacheOracle.declaredTtl(h("Cache-Control", "public, max-age=60")));
        T.eq("s-maxage wins", 300L, CacheOracle.declaredTtl(h("Cache-Control", "max-age=60, s-maxage=300")));
        T.eq("quoted max-age", 5L, CacheOracle.declaredTtl(h("Cache-Control", "max-age=\"5\"")));
        T.eq("no TTL", -1L, CacheOracle.declaredTtl(h("Cache-Control", "no-cache")));
        T.check("no-store detected", CacheOracle.noStore(h("Cache-Control", "no-store")));
        T.check("private detected", CacheOracle.noStore(h("Cache-Control", "private, max-age=0")));
        T.check("public is cacheable", !CacheOracle.noStore(h("Cache-Control", "public, max-age=10")));
        T.eq("vary parsed", List.of("accept-encoding", "origin"), CacheOracle.vary(h("Vary", "Accept-Encoding, Origin")));
        T.check("signals include X-Cache and Age", CacheOracle.signals(h("X-Cache", "HIT", "Age", "1", "Server", "x")).size() == 2);

        // ---- query handling keeps encodings
        T.eq("pathOf", "/a/b", KeyProbes.pathOf("/a/b?x=1"));
        T.eq("queryOf", "x=1&y", KeyProbes.queryOf("/a?x=1&y"));
        T.eq("queryOf none", "", KeyProbes.queryOf("/a"));
        T.eq("param names", List.of("lang", "utm", "flag"), KeyProbes.paramNames("/p?lang=en&utm=a%20b&flag&lang=fr"));
        T.eq("setParam replaces every occurrence", "/p?lang=X&utm=a%20b&lang=X",
                KeyProbes.setParam("/p?lang=en&utm=a%20b&lang=fr", "lang", "X"));
        T.eq("setParam appends", "/p?a=1&b=2", KeyProbes.setParam("/p?a=1", "b", "2"));
        T.eq("setParam on no query", "/p?b=2", KeyProbes.setParam("/p", "b", "2"));
        T.eq("bare parameter kept", "/p?flag&b=2", KeyProbes.setParam("/p?flag", "b", "2"));
        T.eq("without query", "/p", KeyProbes.withoutQuery("/p?a=1"));

        // ---- path variants
        T.eq("toggle case of path only", "/C/PAGE?lang=x", KeyProbes.toggleCase("/c/page?lang=x"));
        T.eq("toggle case keeps escapes", "/A%2fB", KeyProbes.toggleCase("/a%2fb"));
        T.check("letters detected", KeyProbes.hasLetters("/c/page"));
        T.check("no letters in /123/", !KeyProbes.hasLetters("/123/"));
        T.eq("add trailing slash", "/c/page/?a=1", KeyProbes.toggleSlash("/c/page?a=1"));
        T.eq("remove trailing slash", "/c/page", KeyProbes.toggleSlash("/c/page/"));
        T.eq("no slash variant for root", null, KeyProbes.toggleSlash("/?a=1"));
        T.eq("path parameter buster before query", "/c/page;ckmcb=v?lang=x", KeyProbes.withPathParam("/c/page?lang=x", "ckmcb", "v"));

        // ---- Host port
        T.eq("host name", "example.com", KeyProbes.hostName("example.com:8443"));
        T.eq("ipv6 host name", "[::1]", KeyProbes.hostName("[::1]:8080"));
        T.eq("host port", 8443, KeyProbes.hostPort("example.com:8443"));
        T.eq("no host port", -1, KeyProbes.hostPort("example.com"));
        T.eq("ipv6 no port", -1, KeyProbes.hostPort("[::1]"));
        T.eq("with port", "example.com:31337", KeyProbes.withPort("example.com:443", 31337));
        int op = KeyProbes.otherPort("h:10005", 5);
        T.check("other port differs from own", op != 10005 && op >= 10000);

        // ---- cookies and header values
        T.eq("cookie on empty", "ckmcb=1", KeyProbes.withCookie(null, "ckmcb", "1"));
        T.eq("cookie appended", "s=a; ckmcb=1", KeyProbes.withCookie("s=a", "ckmcb", "1"));
        T.eq("Origin carries token", "https://tok.example", KeyProbes.headerValue("Origin", "tok", null, true));
        T.check("User-Agent carries token", KeyProbes.headerValue("User-Agent", "tok", null, false).contains("tok"));
        T.eq("Cookie dimension keeps existing cookies", "s=a; ckmc=tok", KeyProbes.headerValue("Cookie", "tok", "s=a", true));
        T.check("Accept-Encoding uses real encodings", !KeyProbes.headerValue("Accept-Encoding", "tok", null, true)
                .equals(KeyProbes.headerValue("Accept-Encoding", "tok", null, false)));
        T.check("Accept-Encoding not reflection-checked", !KeyProbes.headerReflectable("accept-encoding"));
        T.eq("header list parsed, Host and junk dropped", List.of("Accept-Encoding", "Origin"),
                KeyProbes.headerList("Accept-Encoding, Origin, origin, Host, bad header"));

        // ---- waits
        T.check("waits parsed", Arrays.equals(new int[]{5, 30, 120}, KeyProbes.waits("5, 30, 120")));
        T.check("waits must increase, junk ignored", Arrays.equals(new int[]{1, 3}, KeyProbes.waits("1 x 3 2 0")));
        T.check("blank waits", KeyProbes.waits("").length == 0);

        // ---- sibling paths are unique and keep the query
        List<String[]> sib = KeyProbes.siblings("/c/page/?a=1", "ckmz");
        T.eq("sibling count", 5, sib.size());
        T.eq("css sibling", "/c/page/ckmz.css?a=1", sib.get(0)[1]);
        T.eq("delimiter sibling", "/c/page;ckmz.css?a=1", sib.get(3)[1]);
        T.eq("root sibling", "/ckmz.js", KeyProbes.siblings("/", "ckmz").get(1)[1]);

        // ---- dimension verdicts
        T.eq("HIT for B = UNKEYED", Key.UNKEYED, Profile.decide(State.MISS, State.HIT, State.HIT, State.NONE));
        T.eq("MISS for B with A still cached = KEYED", Key.KEYED, Profile.decide(State.MISS, State.HIT, State.MISS, State.HIT));
        T.eq("A not stored = UNKNOWN", Key.UNKNOWN, Profile.decide(State.MISS, State.MISS, State.NONE, State.NONE));
        T.eq("fresh buster already HIT = UNKNOWN", Key.UNKNOWN, Profile.decide(State.HIT, State.HIT, State.HIT, State.HIT));
        T.eq("A expired before re-check = UNKNOWN", Key.UNKNOWN, Profile.decide(State.MISS, State.HIT, State.MISS, State.MISS));
        T.check("explanations differ", !Profile.explain(State.MISS, State.HIT, State.HIT, State.NONE)
                .equals(Profile.explain(State.MISS, State.HIT, State.MISS, State.HIT)));

        // ---- TTL
        T.check("TTL between waits", Arrays.equals(new long[]{1, 3},
                Profile.ttlBounds(new int[]{1, 3}, new State[]{State.HIT, State.MISS})));
        T.check("TTL above last wait", Arrays.equals(new long[]{30, -1},
                Profile.ttlBounds(new int[]{5, 30}, new State[]{State.HIT, State.HIT})));
        T.check("TTL below first wait", Arrays.equals(new long[]{0, 5},
                Profile.ttlBounds(new int[]{5, 30}, new State[]{State.MISS})));
        T.eq("TTL unknown on NONE", null, Profile.ttlBounds(new int[]{5}, new State[]{State.NONE}));
        T.eq("TTL text range", "1–3 s", Profile.ttlText(new long[]{1, 3}));
        T.eq("TTL text above", "> 30 s", Profile.ttlText(new long[]{30, -1}));
        T.eq("TTL text below", "< 5 s", Profile.ttlText(new long[]{0, 5}));

        // ---- summary and risk
        List<Dim> dims = List.of(
                new Dim("Query parameter: lang", Key.KEYED, false, ""),
                new Dim("Query parameter: utm", Key.UNKEYED, true, ""),
                new Dim("Header: Origin", Key.UNKEYED, false, ""),
                new Dim("Path case", Key.UNKNOWN, false, ""));
        String sum = Profile.summary(dims, "1–3 s");
        T.check("summary lists keyed", sum.contains("Keyed: Query parameter: lang."));
        T.check("summary flags reflected", sum.contains("Query parameter: utm (REFLECTED)"));
        T.check("summary lists undetermined", sum.contains("Undetermined: Path case"));
        T.check("summary has TTL", sum.contains("TTL: 1–3 s"));
        T.eq("only unkeyed + reflected is risky", 1, Profile.risky(dims).size());
        T.eq("risky dimension", "Query parameter: utm", Profile.risky(dims).get(0).name());

        // ---- settings validation (shown inline in the tab)
        T.check("valid header list: no problems", KeyProbes.headerProblems("Accept-Encoding, Origin, X-Forwarded-Host").isEmpty());
        T.eq("bad header name and Host reported", 2, KeyProbes.headerProblems("Bad Header!, Host, Origin").size());
        T.check("valid waits: no problems", KeyProbes.waitProblems("5, 30, 120").isEmpty());
        T.eq("non-number, out of range and non-increasing waits reported", 3, KeyProbes.waitProblems("5, abc, 0, 3, 30").size());
        T.eq("more than 6 waits reported", 1, KeyProbes.waitProblems("1 2 3 4 5 6 7").size());
        T.done();
    }
}
