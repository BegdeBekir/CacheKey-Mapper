package io.github.begdebekir.burp.cachepoison;

import io.github.begdebekir.burp.test.T;

import java.util.List;

public class SelfTest {
    public static void main(String[] args) {
        List<String[]> cf = List.of(new String[]{"CF-Cache-Status", "HIT"}, new String[]{"Content-Type", "text/html"});
        T.eq("cloudflare signal", 1, CacheLogic.signals(cf).size());
        T.check("cloudflare HIT", CacheLogic.hit(cf));
        List<String[]> age = List.of(new String[]{"Age", "120"}, new String[]{"Cache-Control", "public, max-age=600"});
        T.eq("age + public signals", 2, CacheLogic.signals(age).size());
        T.check("age > 0 is a hit", CacheLogic.hit(age));
        List<String[]> none = List.of(new String[]{"Cache-Control", "no-store"}, new String[]{"Content-Type", "text/html"});
        T.check("no signals", CacheLogic.signals(none).isEmpty());
        T.check("no-store detected", CacheLogic.noStore(none));
        T.check("max-age=0 is not a signal", CacheLogic.signals(List.<String[]>of(new String[]{"Cache-Control", "max-age=0"})).isEmpty());

        List<String[]> d = CacheLogic.deceptionPaths("/account/profile", "ab");
        T.check("deception: path segment", d.stream().anyMatch(x -> x[1].equals("/account/profile/cpab.css")));
        T.check("deception: semicolon", d.stream().anyMatch(x -> x[1].equals("/account/profile;cpab.css")));
        T.check("deception: static traversal", d.stream().anyMatch(x -> x[1].equals("/static/..%2faccount/profile")));
        T.check("trailing slash handled", CacheLogic.deceptionPaths("/account/", "ab").stream().anyMatch(x -> x[1].equals("/account/cpab.css")));

        T.eq("withParam new query", "/a?x=1", CacheLogic.withParam("/a", "x", "1"));
        T.eq("withParam existing query", "/a?b=2&x=1", CacheLogic.withParam("/a?b=2", "x", "1"));
        T.eq("header value template", "abc.example", CacheLogic.UNKEYED_HEADERS.get(0).value("abc"));
        T.check("16 header probes", CacheLogic.UNKEYED_HEADERS.size() == 16);
        T.check("smuggling techniques: fat GET + cloaking", CacheLogic.SMUGGLING.contains(CacheLogic.FAT_GET) && CacheLogic.SMUGGLING.contains("utm_content"));
        T.eq("cloaking description", "utm_content=x;lang", CacheLogic.describe("utm_content", "lang"));
        T.done();
    }
}
