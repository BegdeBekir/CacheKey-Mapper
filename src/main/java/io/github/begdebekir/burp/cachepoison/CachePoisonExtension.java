package io.github.begdebekir.burp.cachepoison;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.AuditResult;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.scanner.scancheck.ActiveScanCheck;
import burp.api.montoya.scanner.scancheck.ScanCheckType;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.common.Issues;
import io.github.begdebekir.burp.common.Net;
import io.github.begdebekir.burp.common.ResultsTable;
import io.github.begdebekir.burp.common.Similarity;
import io.github.begdebekir.burp.common.Text;
import io.github.begdebekir.burp.common.Ui;
import io.github.begdebekir.burp.common.Workers;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;

/** CachePoison Probe — web cache poisoning (unkeyed headers/params) and web cache deception. */
public class CachePoisonExtension implements BurpExtension {
    static final String NAME = "CachePoison Probe";
    static final String POISON_BG = "Web caches store responses under a cache key (usually host + path + query). Inputs that change the response but are not part "
            + "of the key are 'unkeyed': an attacker sends them once and the cache serves the poisoned response to every other user.";
    static final String POISON_FIX = "Do not let unkeyed inputs (forwarding headers, tracking parameters) influence responses, or add them to the cache key. "
            + "Strip X-Forwarded-* headers at the edge.";
    static final String DECEPTION_BG = "Web cache deception tricks a cache into storing a victim's private page under a URL that looks static (e.g. /account/x.css). "
            + "The attacker then fetches the cached copy without authentication.";
    static final String DECEPTION_FIX = "Cache only by explicit content type / Cache-Control from the origin, return 404 for unexpected path suffixes, "
            + "and mark private responses with Cache-Control: no-store, private.";

    private MontoyaApi api;
    private ExecutorService pool;
    private ResultsTable table;
    private JCheckBox scanOnlyCached;
    private JCheckBox cpdosInScan;
    private final AtomicInteger n = new AtomicInteger();

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "cachepoison", 2);
        api.scanner().registerActiveScanCheck(new Check(), ScanCheckType.PER_REQUEST);
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        SwingUtilities.invokeLater(() -> {
            scanOnlyCached = new JCheckBox("Active scan: only test responses that show cache headers", Ui.prefBool(api, "cp.only", true));
            scanOnlyCached.addActionListener(e -> Ui.savePrefBool(api, "cp.only", scanOnlyCached.isSelected()));
            cpdosInScan = new JCheckBox("Active scan: also test cache-poisoned DoS (cache-busted URLs only)", Ui.prefBool(api, "cp.cpdos", true));
            cpdosInScan.addActionListener(e -> Ui.savePrefBool(api, "cp.cpdos", cpdosInScan.isSelected()));
            table = new ResultsTable(api, new String[]{"#", "Test", "URL", "Input", "Result", "Cache signals"},
                    new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class});
            table.persistIn("table");
            table.setColumnWidths(40, 90, 360, 260, 300, 260);
            JPanel top = new JPanel(new BorderLayout());
            top.add(Ui.header("CachePoison Probe — web cache poisoning & deception",
                    "Right-click a request → <b>CachePoison Probe</b>. Every probe uses its own cache-buster, so real users never get a poisoned page. "
                            + "Poisoning is only reported as confirmed when a clean follow-up request returns the injected value from the cache."), BorderLayout.NORTH);
            top.add(Ui.row(scanOnlyCached, cpdosInScan), BorderLayout.SOUTH);
            JPanel root = new JPanel(new BorderLayout());
            root.add(top, BorderLayout.NORTH);
            root.add(table, BorderLayout.CENTER);
            Ui.themed(api, root);
            api.userInterface().registerSuiteTab(NAME, root);
        });
        api.logging().logToOutput(NAME + " loaded.");
    }

    static List<String[]> headers(HttpRequestResponse rr) {
        List<String[]> l = new ArrayList<>();
        if (Net.ok(rr)) for (HttpHeader h : rr.response().headers()) l.add(new String[]{h.name(), h.value()});
        return l;
    }

    private void row(boolean toTable, String test, HttpRequest req, String input, String result, HttpRequestResponse rr, Color c, HttpRequestResponse... more) {
        if (!toTable || table == null) return;
        LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
        if (rr != null) m.put("Probe", rr);
        int i = 2;
        for (HttpRequestResponse x : more) if (x != null) m.put("Follow-up " + (i++ - 1), x);
        table.add(new Object[]{n.incrementAndGet(), test, Text.truncate(req.url(), 140), input, result,
                String.join("; ", CacheLogic.signals(headers(rr)))}, c, m);
    }

    // -------------------------------------------------------------- poisoning

    List<AuditIssue> poisoning(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = base.request();
        if (!req.method().equalsIgnoreCase("GET")) return issues;

        for (CacheLogic.HeaderProbe hp : CacheLogic.UNKEYED_HEADERS) {
            String canary = "cp" + Text.rand(6);
            String path = CacheLogic.withParam(req.path(), "cpcb", Text.rand(8));
            HttpRequest poison = Net.setHeader(req.withPath(path), hp.header(), hp.value(canary));
            HttpRequestResponse p1 = Net.send(http, poison);
            if (p1 == null) continue;
            if (!p1.response().toString().contains(canary)) {
                if (toTable) row(true, "Header", req, hp.header(), "not reflected", p1, null);
                continue;
            }
            Net.send(http, poison);                                  // some caches store on the 2nd miss
            HttpRequestResponse clean = Net.send(http, req.withPath(path));
            boolean confirmed = clean != null && clean.response().toString().contains(canary);
            if (confirmed) {
                row(toTable, "Header", req, hp.header() + ": " + hp.value(canary), "POISONED — clean request returned the canary", p1, ResultsTable.RED, clean);
                issues.add(Issues.issue("Web cache poisoning via unkeyed header " + hp.header(),
                        "The header " + Issues.code(hp.header() + ": " + hp.value(canary)) + " is reflected and is <b>not part of the cache key</b>: "
                                + "a follow-up request without the header (same cache-buster URL) was served the injected value " + Issues.code(canary) + " from the cache.",
                        POISON_FIX, POISON_BG, base, AuditIssueSeverity.HIGH, AuditIssueConfidence.CERTAIN,
                        Issues.mark(p1, canary, canary), Issues.markResponse(clean, canary)));
            } else {
                boolean interesting = !hp.header().equals("User-Agent") && !hp.header().equals("Accept-Language") && !hp.header().equals("Origin");
                row(toTable, "Header", req, hp.header() + ": " + hp.value(canary), "reflected, not cached", p1, interesting ? ResultsTable.YELLOW : null, clean);
                if (interesting) {
                    issues.add(Issues.issue("Unkeyed header candidate reflected: " + hp.header(),
                            "The header " + Issues.code(hp.header()) + " is reflected in the response but caching could not be confirmed. "
                                    + "If a cache sits in front of this endpoint (or the response becomes cacheable), it may be usable for cache poisoning.",
                            POISON_FIX, POISON_BG, base, AuditIssueSeverity.INFORMATION, AuditIssueConfidence.FIRM, Issues.mark(p1, canary, canary)));
                }
            }
        }

        for (String param : CacheLogic.UNKEYED_PARAMS) {
            String canary = "cp" + Text.rand(6);
            String cb = Text.rand(8);
            String keyed = CacheLogic.withParam(req.path(), "cpcb", cb);
            HttpRequestResponse p1 = Net.send(http, req.withPath(CacheLogic.withParam(keyed, param, canary)));
            if (p1 == null || !p1.response().toString().contains(canary)) {
                if (toTable && p1 != null) row(true, "Param", req, param, "not reflected", p1, null);
                continue;
            }
            Net.send(http, req.withPath(CacheLogic.withParam(keyed, param, canary)));
            HttpRequestResponse clean = Net.send(http, req.withPath(keyed));
            boolean confirmed = clean != null && clean.response().toString().contains(canary);
            row(toTable, "Param", req, param + "=" + canary, confirmed ? "POISONED — parameter excluded from cache key" : "reflected, keyed", p1,
                    confirmed ? ResultsTable.RED : null, clean);
            if (confirmed) {
                issues.add(Issues.issue("Web cache poisoning via unkeyed parameter " + param,
                        "The query parameter " + Issues.code(param) + " is reflected but excluded from the cache key: a request without it returned the injected value "
                                + Issues.code(canary) + " from the cache.",
                        POISON_FIX, POISON_BG, base, AuditIssueSeverity.HIGH, AuditIssueConfidence.CERTAIN,
                        Issues.mark(p1, canary, canary), Issues.markResponse(clean, canary)));
            }
        }
        issues.addAll(smuggledParams(base, http, toTable));
        return issues;
    }

    /**
     * Cache-poisoned denial of service: a header the cache does not key but the origin rejects (oversized, meta characters, method
     * override). If the cache stores the error, a clean request with the same URL gets the error too: the page is down for everyone.
     * Each probe uses its own cache-buster, so only that throw-away URL is affected.
     */
    List<AuditIssue> cpdos(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = base.request();
        if (!req.method().equalsIgnoreCase("GET")) return issues;
        String probeUrl = CacheLogic.withParam(req.path(), "cpcb", Text.rand(8));
        HttpRequestResponse ok = Net.send(http, req.withPath(probeUrl));
        if (ok == null || Net.status(ok) >= 400) return issues;
        int okStatus = Net.status(ok);
        Set<String> found = new java.util.HashSet<>();
        for (CacheLogic.CpdosProbe cp : CacheLogic.cpdosProbes()) {
            if (found.contains(cp.label())) continue;
            String path = CacheLogic.withParam(req.path(), "cpcb", Text.rand(8));
            HttpRequestResponse p1 = Net.send(http, Net.setHeader(req.withPath(path), cp.header(), cp.value()));
            if (p1 == null) continue;
            int bad = Net.status(p1);
            if (bad < 400 || bad == okStatus) {
                if (toTable) row(true, "CPDoS", req, cp.header(), "accepted (" + bad + ")", p1, null);
                continue;
            }
            HttpRequestResponse clean = Net.send(http, req.withPath(path));
            boolean poisoned = clean != null && Net.status(clean) == bad;
            row(toTable, "CPDoS", req, cp.header() + (cp.value().length() > 40 ? " (" + cp.value().length() + " bytes)" : ": " + cp.value()),
                    poisoned ? "POISONED — clean request got the cached " + bad : "origin error " + bad + ", not cached", p1,
                    poisoned ? ResultsTable.RED : null, clean);
            if (!poisoned) continue;
            found.add(cp.label());
            issues.add(Issues.issue("Cache-poisoned denial of service (" + cp.label() + ")",
                    "The header " + Issues.code(cp.header() + (cp.value().length() > 40 ? " (" + cp.value().length() + " bytes)" : ": " + cp.value()))
                            + " made the origin answer <b>" + bad + "</b> instead of " + okStatus + ". The cache stored that error: a normal request for the same "
                            + "URL without the header was also answered with <b>" + Net.status(clean) + "</b>.<br><br>"
                            + "An attacker can repeat this for the real URL (without the cache-buster) whenever the cache entry expires and take the page offline for every visitor.",
                    "Do not cache error responses (or only for a very short time), make the cache reject the same malformed headers as the origin, "
                            + "and disable method-override headers on the origin.",
                    POISON_BG, base, AuditIssueSeverity.MEDIUM, AuditIssueConfidence.CERTAIN, p1, clean));
        }
        return issues;
    }

    /**
     * Keyed query parameters smuggled past the cache key:
     * <ul><li><b>fat GET</b> — the parameter is sent in the body of a GET (the back-end reads it, the cache keys only the URL);</li>
     * <li><b>parameter cloaking</b> — it is hidden inside an excluded parameter, {@code utm_content=x;lang=evil}: the cache drops the
     * whole utm_* pair while frameworks that split on ';' (Rails, some Python / Java stacks) still see {@code lang=evil}.</li></ul>
     */
    List<AuditIssue> smuggledParams(HttpRequestResponse base, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = base.request();
        java.util.Set<String> names = new java.util.LinkedHashSet<>();
        for (var qp : req.parameters()) if (qp.type() == burp.api.montoya.http.message.params.HttpParameterType.URL) names.add(qp.name());
        for (String name : names) {
            for (String technique : CacheLogic.SMUGGLING) {
                String canary = "cp" + Text.rand(6);
                String keyed = CacheLogic.withParam(req.path(), "cpcb", Text.rand(8));
                HttpRequest poison = CacheLogic.FAT_GET.equals(technique)
                        ? Net.setHeader(req.withPath(keyed), "Content-Type", "application/x-www-form-urlencoded").withBody(name + "=" + canary)
                        : req.withPath(CacheLogic.withParam(keyed, technique, "x;" + name + "=" + canary));
                HttpRequestResponse p1 = Net.send(http, poison);
                if (p1 == null || !p1.response().toString().contains(canary)) {
                    if (toTable && p1 != null) row(true, "Smuggled param", req, CacheLogic.describe(technique, name), "not reflected", p1, null);
                    continue;
                }
                Net.send(http, poison);
                HttpRequest cleanReq = req.withPath(keyed);
                if (CacheLogic.FAT_GET.equals(technique)) cleanReq = Net.removeHeaderAll(req.withPath(keyed), "Content-Type").withBody("");
                HttpRequestResponse clean = Net.send(http, cleanReq);
                boolean confirmed = clean != null && clean.response().toString().contains(canary);
                row(toTable, "Smuggled param", req, CacheLogic.describe(technique, name) + " = " + canary,
                        confirmed ? "POISONED — clean request returned the canary" : "back-end accepts it, not cached", p1,
                        confirmed ? ResultsTable.RED : ResultsTable.YELLOW, clean);
                if (confirmed) {
                    String how = CacheLogic.FAT_GET.equals(technique)
                            ? "sent in the <b>body of a GET request</b> (fat GET): the back-end reads the body parameter while the cache keys only the URL"
                            : "hidden inside the excluded parameter " + Issues.code(technique) + " (<b>parameter cloaking</b>, " + Issues.code(technique + "=x;" + name + "=" + canary)
                            + "): the cache strips the whole pair, the back-end splits on ';' and uses the smuggled value";
                    issues.add(Issues.issue("Web cache poisoning via " + (CacheLogic.FAT_GET.equals(technique) ? "fat GET" : "parameter cloaking") + " (" + name + ")",
                            "The keyed parameter " + Issues.code(name) + " was " + how + ". A normal request for the same URL was then served the injected value "
                                    + Issues.code(canary) + " from the cache, so every visitor can receive attacker-controlled content.",
                            POISON_FIX + " Reject bodies on GET requests and make the cache and the application parse query strings identically.",
                            POISON_BG, base, AuditIssueSeverity.HIGH, AuditIssueConfidence.CERTAIN,
                            Issues.mark(p1, canary, canary), Issues.markResponse(clean, canary)));
                    break;
                }
            }
        }
        return issues;
    }

    // -------------------------------------------------------------- deception

    List<AuditIssue> deception(HttpRequestResponse original, Http http, boolean toTable) {
        List<AuditIssue> issues = new ArrayList<>();
        HttpRequest req = original.request();
        if (!req.method().equalsIgnoreCase("GET")) return issues;
        boolean authed = req.hasHeader("Cookie") || req.hasHeader("Authorization");
        if (!authed) {
            if (toTable) row(true, "Deception", req, "-", "skipped: request has no Cookie/Authorization", null, null);
            return issues;
        }
        HttpRequestResponse base = Net.ok(original) ? original : Net.send(http, req);
        if (base == null) return issues;
        HttpRequest anonymous = Net.removeHeaderAll(Net.removeHeaderAll(req, "Cookie"), "Authorization");
        HttpRequestResponse anonOriginal = Net.send(http, anonymous);
        String q = req.query() == null || req.query().isEmpty() ? "" : "?" + req.query();
        for (String[] d : CacheLogic.deceptionPaths(req.pathWithoutQuery(), Text.rand(5))) {
            String path = d[1] + q;
            HttpRequestResponse authedRr = Net.send(http, req.withPath(path));
            if (authedRr == null) continue;
            double sim = Similarity.score(Net.body(base), Net.body(authedRr));
            boolean sameContent = authedRr.response().statusCode() == base.response().statusCode() && sim >= 0.8;
            if (!sameContent) {
                if (toTable) row(true, "Deception", req, d[0] + " " + path, "path not treated as the same page (" + authedRr.response().statusCode() + ")", authedRr, null);
                continue;
            }
            Net.send(http, req.withPath(path));
            HttpRequestResponse anon = Net.send(http, anonymous.withPath(path));
            boolean leaked = anon != null && Similarity.score(Net.body(authedRr), Net.body(anon)) >= 0.9
                    && (anonOriginal == null || Similarity.score(Net.body(anonOriginal), Net.body(anon)) < 0.9);
            List<String> sig = CacheLogic.signals(headers(authedRr));
            boolean cacheable = !CacheLogic.noStore(headers(authedRr)) && !sig.isEmpty();
            if (leaked) {
                row(toTable, "Deception", req, d[0] + " " + path, "CONFIRMED — unauthenticated request got the private page", authedRr, ResultsTable.RED, anon);
                issues.add(Issues.issue("Web cache deception (" + d[0] + ")",
                        "Requesting " + Issues.code(path) + " while logged in returns the private page, and the same URL fetched <b>without cookies</b> "
                                + "returned that private content from the cache. An attacker can lure a victim to this URL and then read the cached copy.",
                        DECEPTION_FIX, DECEPTION_BG, original, AuditIssueSeverity.HIGH, AuditIssueConfidence.FIRM, base, authedRr, anon));
            } else {
                row(toTable, "Deception", req, d[0] + " " + path, cacheable ? "same page served, cache headers present (not confirmed)" : "same page served, not cached",
                        authedRr, cacheable ? ResultsTable.ORANGE : ResultsTable.YELLOW, anon);
                if (cacheable) {
                    issues.add(Issues.issue("Possible web cache deception (" + d[0] + ")",
                            "The private page is also served at " + Issues.code(path) + " and the response carries cache headers ("
                                    + Text.html(String.join("; ", sig)) + "), but the cached copy was not observed without authentication. Retest after the cache TTL.",
                            DECEPTION_FIX, DECEPTION_BG, original, AuditIssueSeverity.MEDIUM, AuditIssueConfidence.TENTATIVE, base, authedRr));
                }
            }
        }
        return issues;
    }

    private final class Check implements ActiveScanCheck {
        @Override public String checkName() { return "CachePoison Probe"; }

        @Override
        public AuditResult doCheck(HttpRequestResponse base, AuditInsertionPoint ip, Http http) {
            if (!Net.ok(base) || Net.isStatic(base.request())) return AuditResult.auditResult();
            boolean only = scanOnlyCached == null || scanOnlyCached.isSelected();
            if (only && CacheLogic.signals(headers(base)).isEmpty()) return AuditResult.auditResult();
            List<AuditIssue> all = new ArrayList<>(poisoning(base, http, false));
            all.addAll(deception(base, http, false));
            if (cpdosInScan == null || cpdosInScan.isSelected()) all.addAll(cpdos(base, http, false));
            return AuditResult.auditResult(all);
        }

        @Override
        public ConsolidationAction consolidateIssues(AuditIssue a, AuditIssue b) {
            return Issues.consolidate(a, b);
        }
    }

    private void report(List<AuditIssue> issues) {
        for (AuditIssue i : issues) {
            try {
                api.siteMap().add(i);
            } catch (Exception ignored) {
                // Community edition
            }
        }
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            if (sel.isEmpty()) return List.of();
            JMenuItem poison = new JMenuItem("CachePoison Probe: test cache poisoning (" + (CacheLogic.UNKEYED_HEADERS.size() + CacheLogic.UNKEYED_PARAMS.size()) + " inputs)");
            poison.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> report(poisoning(rr, api.http(), true)))));
            JMenuItem decept = new JMenuItem("CachePoison Probe: test web cache deception");
            decept.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> report(deception(rr, api.http(), true)))));
            JMenuItem dos = new JMenuItem("CachePoison Probe: test cache-poisoned denial of service (CPDoS)");
            dos.addActionListener(e -> sel.forEach(rr -> Workers.run(api, pool, () -> report(cpdos(rr, api.http(), true)))));
            return List.of(poison, decept, dos);
        }
    }
}
