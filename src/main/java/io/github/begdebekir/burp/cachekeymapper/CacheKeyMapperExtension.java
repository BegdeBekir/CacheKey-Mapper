package io.github.begdebekir.burp.cachekeymapper;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import io.github.begdebekir.burp.cachekeymapper.CacheOracle.Mode;
import io.github.begdebekir.burp.cachekeymapper.CacheOracle.State;
import io.github.begdebekir.burp.cachekeymapper.KeyProbes.Buster;
import io.github.begdebekir.burp.cachekeymapper.Profile.Dim;
import io.github.begdebekir.burp.cachekeymapper.Profile.Key;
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
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

/**
 * CacheKey Mapper — a web-cache key profiler.
 *
 * <p>For a cached endpoint it determines empirically what the cache uses as its key: which query parameters are keyed
 * or ignored, whether the query string is keyed at all, whether path case, a trailing slash, the Host port or selected
 * request headers change the key, the effective TTL, and which sibling paths (static extensions, delimiters) are
 * cached. Each dimension is tested by priming an isolated entry with value A and asking for it with value B: a HIT
 * means the input is not part of the key. Every probe carries its own random cache-buster, found and validated first,
 * so the cache entries real users receive are never written with probe values.</p>
 */
public class CacheKeyMapperExtension implements BurpExtension {
    /** Shown in Burp's Extensions list and the BApp Store; the tab keeps the short name. */
    static final String NAME = "CacheKey Mapper \u2013 Web Cache Key Profiler";
    static final String TAB = "CacheKey Mapper";
    static final String MENU = "CacheKey-Mapper: profile this endpoint";
    static final String DEFAULT_HEADERS = "Accept-Encoding, Accept-Language, Origin, User-Agent, Cookie";
    static final String SUMMARY = "Profile summary";
    static final String TTL = "TTL";
    static final int MAX_PARAMS = 20;
    /** Request headers removed from the base request: they make caches revalidate or bypass the stored copy. */
    static final List<String> BYPASS_HEADERS = List.of("If-None-Match", "If-Modified-Since", "If-Match",
            "If-Unmodified-Since", "If-Range", "Range", "Cache-Control", "Pragma");

    private MontoyaApi api;
    private ExecutorService pool;
    private volatile ResultsTable table;
    private final AtomicInteger counter = new AtomicInteger();
    private final AtomicInteger profiled = new AtomicInteger();
    private final AtomicInteger unkeyedCount = new AtomicInteger();
    private final AtomicInteger reflectedCount = new AtomicInteger();
    /** Incremented by "Stop": profiles started under an older generation abort at their next request. */
    private final AtomicInteger generation = new AtomicInteger();

    private JTextField headers;
    private JTextField ttlWaits;
    private JCheckBox siblings;
    private JCheckBox reportIssues;
    private JCheckBox scopeOnly;
    private JSpinner delayMs;
    private JSpinner budget;
    private JLabel stats;
    private JLabel problem;

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        pool = Workers.pool(api, "cachekeymapper", 2);
        SwingUtilities.invokeLater(() -> {
            JComponent ui = buildUi();
            Ui.themed(api, ui);
            api.userInterface().registerSuiteTab(TAB, ui);
        });
        api.userInterface().registerContextMenuItemsProvider(new Menu());
        api.extension().registerUnloadingHandler(() -> {
            generation.incrementAndGet();
            try {
                if (table != null) table.saveNow();
            } catch (Throwable t) {
                api.logging().logToError("Could not save results: " + t, t);
            }
            if (pool != null) pool.shutdownNow();
        });
        api.logging().logToOutput(NAME + " loaded — right-click a cached GET request and choose \"" + MENU + "\".");
    }

    // ------------------------------------------------------------------ UI

    private JComponent buildUi() {
        headers = new JTextField(Ui.pref(api, "ckm.headers", DEFAULT_HEADERS), 40);
        headers.setToolTipText("Request headers tested as key dimensions (comma-separated).");
        ttlWaits = new JTextField(Ui.pref(api, "ckm.waits", "5, 30, 120"), 20);
        ttlWaits.setToolTipText("Seconds after priming at which the entry is re-requested to measure the TTL. Blank = only the declared max-age.");
        siblings = new JCheckBox("Test sibling paths (static extensions, delimiters)", Ui.prefBool(api, "ckm.siblings", true));
        reportIssues = new JCheckBox("Report profiles as Burp issues", Ui.prefBool(api, "ckm.issues", true));
        scopeOnly = new JCheckBox("Only profile in-scope URLs", Ui.prefBool(api, "ckm.scope", true));
        delayMs = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "ckm.delay", "0"), 0), 0, 10000, 50));
        budget = new JSpinner(new SpinnerNumberModel(parseInt(Ui.pref(api, "ckm.budget", "200"), 200), 20, 5000, 10));
        stats = new JLabel("Profiled: 0 | Unkeyed inputs: 0 | Unkeyed + reflected: 0");
        problem = Ui.plainLabel(" ");
        problem.setForeground(new Color(0xC0, 0x30, 0x30));
        javax.swing.event.DocumentListener check = new javax.swing.event.DocumentListener() {
            @Override public void insertUpdate(javax.swing.event.DocumentEvent e) { showProblems(); }
            @Override public void removeUpdate(javax.swing.event.DocumentEvent e) { showProblems(); }
            @Override public void changedUpdate(javax.swing.event.DocumentEvent e) { showProblems(); }
        };
        headers.getDocument().addDocumentListener(check);
        ttlWaits.getDocument().addDocumentListener(check);

        JButton save = Ui.button("Save settings", e -> saveSettings());
        JButton stop = Ui.button("Stop running profiles", e -> {
            generation.incrementAndGet();
            log("stop requested — running profiles end at their next request.");
        });

        JPanel left = Ui.stack(
                Ui.field("Headers to test: ", headers),
                Ui.field("TTL re-check after (seconds): ", ttlWaits),
                Ui.row(siblings));
        JPanel right = Ui.stack(
                Ui.field("Delay between requests (ms): ", delayMs),
                Ui.field("Request budget per endpoint: ", budget),
                Ui.row(scopeOnly, reportIssues),
                Ui.row(save, stop, stats),
                problem);
        JPanel config = new JPanel(new GridLayout(1, 2, 8, 0));
        config.add(left);
        config.add(right);

        table = new ResultsTable(api,
                new String[]{"#", "URL", "Dimension", "Probe (A → B)", "Result", "Confidence", "Detail"},
                new Class<?>[]{Integer.class, String.class, String.class, String.class, String.class, String.class, String.class});
        table.persistIn("table");
        table.setReportTitle("CacheKey Mapper — web cache key profiles");
        table.setColumnWidths(45, 300, 190, 260, 110, 80, 420);

        JPanel top = new JPanel(new BorderLayout());
        top.add(Ui.header("CacheKey Mapper — what does the cache key on?",
                "Profiles a cached endpoint: for each input, an isolated entry is primed with value A and requested with "
                        + "value B. <b>KEYED</b> = B missed; <b>UNKEYED</b> = B was served A's copy. Every probe uses its own "
                        + "cache-buster, so real cache entries are never changed."), BorderLayout.NORTH);
        top.add(config, BorderLayout.CENTER);

        JPanel root = new JPanel(new BorderLayout());
        root.add(top, BorderLayout.NORTH);
        root.add(table, BorderLayout.CENTER);
        showProblems();
        return root;
    }

    /** Shows the setting entries that will be ignored under the settings. Must be called on the EDT. */
    private void showProblems() {
        List<String> bad = new ArrayList<>();
        for (String p : KeyProbes.headerProblems(headers.getText())) bad.add("Headers: " + p);
        for (String p : KeyProbes.waitProblems(ttlWaits.getText())) bad.add("TTL: " + p);
        problem.setText(bad.isEmpty() ? " " : "Ignored settings: " + String.join("; ", bad));
    }

    private void saveSettings() {
        showProblems();
        Ui.savePref(api, "ckm.headers", headers.getText());
        Ui.savePref(api, "ckm.waits", ttlWaits.getText());
        Ui.savePrefBool(api, "ckm.siblings", siblings.isSelected());
        Ui.savePrefBool(api, "ckm.issues", reportIssues.isSelected());
        Ui.savePrefBool(api, "ckm.scope", scopeOnly.isSelected());
        Ui.savePref(api, "ckm.delay", String.valueOf(delayMs.getValue()));
        Ui.savePref(api, "ckm.budget", String.valueOf(budget.getValue()));
    }

    private static int parseInt(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (RuntimeException e) { return def; }
    }

    /** Settings snapshot taken on the EDT when a profile is started, so workers never read Swing components. */
    record Settings(List<String> headers, int[] waits, boolean siblings, boolean issues, boolean scopeOnly,
                    int delay, int budget) {}

    private Settings snapshot() {
        return new Settings(KeyProbes.headerList(headers.getText()), KeyProbes.waits(ttlWaits.getText()),
                siblings.isSelected(), reportIssues.isSelected(), scopeOnly.isSelected(),
                (Integer) delayMs.getValue(), (Integer) budget.getValue());
    }

    // ------------------------------------------------------------------ engine

    /** One response with what the oracle needs. */
    record Shot(HttpRequestResponse rr, long ms, List<String[]> headers, String body, int status) {}

    /** Ends a profile early (stop button, budget, unload). */
    static final class Abort extends RuntimeException {
        private static final long serialVersionUID = 1L;
        Abort(String why) { super(why, null, false, false); }
    }

    /** Outcome of one A/B attempt. */
    private record Attempt(Key key, boolean reflected, String why, LinkedHashMap<String, HttpRequestResponse> msgs,
                           HttpRequestResponse aRr, HttpRequestResponse bRr, boolean stored) {}

    static List<String[]> headersOf(HttpRequestResponse rr) {
        List<String[]> out = new ArrayList<>();
        if (!Net.ok(rr)) return out;
        for (HttpHeader h : rr.response().headers()) out.add(new String[]{h.name(), h.value()});
        return out;
    }

    static String tok() {
        return "ckm" + Text.rand(7);
    }

    /** Profiles one endpoint. Runs on the worker pool. */
    void profile(HttpRequestResponse base, Settings s) {
        HttpRequest req = clean(base.request());
        String url = req.url();
        try {
            if (s.scopeOnly() && !api.scope().isInScope(url)) {
                addRow(url, SUMMARY, "—", "SKIPPED", "—", "out of scope (untick \"Only profile in-scope URLs\" to allow)", null, null);
                return;
            }
            new Run(req, url, s).run();
        } catch (Throwable t) {
            log("error profiling " + url + ": " + t);
            api.logging().logToError(stack(t));
        }
    }

    private static HttpRequest clean(HttpRequest r) {
        HttpRequest out = r;
        for (String h : BYPASS_HEADERS) out = Net.removeHeaderAll(out, h);
        return out;
    }

    private final class Run {
        final HttpRequest req;
        final String url;
        final Settings s;
        final int gen = generation.get();
        int sent;
        Mode mode;
        Buster buster;
        Shot baseline;
        final List<Dim> dims = new ArrayList<>();

        Run(HttpRequest req, String url, Settings s) {
            this.req = req;
            this.url = url;
            this.s = s;
        }

        Shot send(HttpRequest r) {
            if (generation.get() != gen || Thread.currentThread().isInterrupted()) throw new Abort("stopped");
            if (sent >= s.budget()) throw new Abort("request budget (" + s.budget() + ") reached");
            sent++;
            long t0 = System.nanoTime();
            HttpRequestResponse rr = Net.send(api, r);
            long ms = (System.nanoTime() - t0) / 1_000_000L;
            if (s.delay() > 0) Workers.sleep(s.delay());
            return new Shot(rr, ms, headersOf(rr), Net.body(rr), Net.status(rr));
        }

        void ageGap() {
            if (mode == Mode.AGE) Workers.sleep(1100);
        }

        HttpRequest bust(HttpRequest r, String v) {
            return switch (buster) {
                case QUERY -> r.withPath(KeyProbes.setParam(r.path(), KeyProbes.BUSTER, v));
                case COOKIE -> Net.setHeader(r, "Cookie", KeyProbes.withCookie(r.headerValue("Cookie"), KeyProbes.BUSTER, v));
                case PATH_PARAM -> r.withPath(KeyProbes.withPathParam(r.path(), KeyProbes.BUSTER, v));
            };
        }

        State first(Shot x) {
            return mode.low() ? State.MISS : CacheOracle.stateFor(mode, x.headers());
        }

        State state(Shot x, Shot prime) {
            if (x.rr() == null || !Net.ok(x.rr())) return State.NONE;
            return switch (mode) {
                case HEADER, AGE -> CacheOracle.stateFor(mode, x.headers());
                case BODY -> CacheOracle.bodyState(prime.body(), x.body());
                case TIMING -> CacheOracle.timingState(prime.ms(), x.ms());
            };
        }

        void run() {
            String outcome;
            String note = "";
            try {
                baseline = send(req);
                if (!Net.ok(baseline.rr())) {
                    addRow(url, SUMMARY, "—", "NO RESPONSE", "—", "the base request got no response", null, null);
                    return;
                }
                String failure = discover();
                if (failure == null) {
                    dimensions();
                    String ttl = ttl();
                    if (s.siblings()) siblings();
                    outcome = "CACHED";
                    note = Profile.summary(dims, ttl);
                } else {
                    outcome = failure.startsWith("cached") ? "CACHED (NOT PROFILED)" : "NOT CACHED";
                    note = failure;
                    if (mode == null) mode = CacheOracle.headerMode(baseline.headers());
                    if (s.siblings() && mode != null && !mode.low()) siblings();
                }
            } catch (Abort a) {
                outcome = "INCOMPLETE";
                note = "profile ended early: " + a.getMessage() + ". " + Profile.summary(dims, null);
            }
            String probe = buster == null ? "no isolating cache-buster" : "cache-buster: " + buster.label;
            String conf = mode == null ? "—" : mode.confidence;
            String detail = note + " Oracle: " + (mode == null ? "none" : mode.label) + ". Requests sent: " + sent + ".";
            LinkedHashMap<String, HttpRequestResponse> m = new LinkedHashMap<>();
            m.put("Baseline", baseline == null ? null : baseline.rr());
            Color c = Profile.risky(dims).isEmpty() ? null : ResultsTable.ORANGE;
            table.add(new Object[]{counter.incrementAndGet(), url, SUMMARY, probe, outcome, conf, detail}, c, m);
            profiled.incrementAndGet();
            updateStats();
            if (s.issues() && outcome.startsWith("CACHED") && !dims.isEmpty()) reportProfile(detail);
        }

        // ---------------------------------------------------------- 1. cache-buster discovery

        /** Finds a cache-buster the cache keys on. Returns null on success, otherwise why profiling cannot proceed. */
        String discover() {
            boolean sawCaching = false;
            for (Buster b : Buster.values()) {
                buster = b;
                String v1 = tok(), v2 = tok();
                HttpRequest q1 = bust(req, v1), q3 = bust(req, v2);
                Shot r1 = send(q1);
                if (!Net.ok(r1.rr())) continue;
                Mode m = CacheOracle.headerMode(r1.headers());
                if (m == Mode.AGE) Workers.sleep(1100);
                Shot r2 = send(q1);
                Shot r3 = send(q3);
                if (!Net.ok(r2.rr()) || !Net.ok(r3.rr())) continue;
                if (m != null) {
                    State s1 = CacheOracle.stateFor(m, r1.headers());
                    State s2 = CacheOracle.stateFor(m, r2.headers());
                    State s3 = CacheOracle.stateFor(m, r3.headers());
                    if (s1 == State.HIT || s2 == State.HIT || s3 == State.HIT) sawCaching = true;
                    if (s1 == State.MISS && s2 == State.HIT && s3 == State.MISS) {
                        mode = m;
                        return null;
                    }
                } else {
                    Mode f = CacheOracle.fallbackMode(r1.body(), r2.body(), r3.body(), v1, v2, r1.ms(), r2.ms(), r3.ms());
                    if (f != null) {
                        mode = f;
                        return null;
                    }
                    if (r1.ms() >= 20 && r2.ms() * 2 < r1.ms() && r3.ms() * 2 < r1.ms()) sawCaching = true;
                }
            }
            buster = null;
            return sawCaching
                    ? "cached, but no cache-buster (query parameter, cookie, path parameter) is part of the key, so every "
                        + "probe would write into the entries real users receive — profiling stopped"
                    : "not cached: no request was served from a cache (Cache-Control: "
                        + (CacheOracle.noStore(baseline.headers()) ? "no-store/private" : "no shared-cache restriction") + ")";
        }

        // ---------------------------------------------------------- 2. key dimensions

        void dimensions() {
            String t = req.path();
            int n = 0;
            for (String name : KeyProbes.paramNames(t)) {
                if (name.equals(KeyProbes.BUSTER) || n++ >= MAX_PARAMS) continue;
                String a = tok(), b = tok();
                dim("Query parameter: " + name, name + "=" + a + " → " + name + "=" + b,
                        r -> r.withPath(KeyProbes.setParam(r.path(), name, a)),
                        r -> r.withPath(KeyProbes.setParam(r.path(), name, b)), a, b);
            }
            String a = tok(), b = tok();
            dim("Unknown query parameter", KeyProbes.EXTRA_PARAM + "=" + a + " → " + KeyProbes.EXTRA_PARAM + "=" + b,
                    r -> r.withPath(KeyProbes.setParam(r.path(), KeyProbes.EXTRA_PARAM, a)),
                    r -> r.withPath(KeyProbes.setParam(r.path(), KeyProbes.EXTRA_PARAM, b)), a, b);

            String q = KeyProbes.queryOf(t);
            if (!q.isEmpty()) {
                dim("Whole query string", "?" + Text.truncate(q, 60) + " → (no query)",
                        r -> r, r -> r.withPath(KeyProbes.withoutQuery(r.path())), null, null);
            } else {
                String c = tok();
                dim("Whole query string", "(no query) → ?" + c,
                        r -> r, r -> r.withPath(r.path() + "?" + c), null, c);
            }
            if (KeyProbes.hasLetters(t)) {
                dim("Path case", KeyProbes.pathOf(t) + " → " + KeyProbes.pathOf(KeyProbes.toggleCase(t)),
                        r -> r, r -> r.withPath(KeyProbes.toggleCase(r.path())), null, null);
            }
            String slash = KeyProbes.toggleSlash(t);
            if (slash != null) {
                dim("Trailing slash", KeyProbes.pathOf(t) + " → " + KeyProbes.pathOf(slash),
                        r -> r, r -> r.withPath(KeyProbes.toggleSlash(r.path())), null, null);
            }
            String host = req.headerValue("Host");
            if (host != null && !host.isBlank()) {
                int port = KeyProbes.otherPort(host, Text.randInt(0, 49_999));
                String odd = KeyProbes.withPort(host, port);
                dim("Host port", odd + " → " + host,
                        r -> Net.setHeader(r, "Host", odd), r -> r, odd, null);
            }
            for (String h : s.headers()) {
                String orig = req.headerValue(h);
                String ta = tok(), tb = tok();
                String va = KeyProbes.headerValue(h, ta, orig, true), vb = KeyProbes.headerValue(h, tb, orig, false);
                dim("Header: " + h, Text.truncate(va, 50) + " → " + Text.truncate(vb, 50),
                        r -> Net.setHeader(r, h, va), r -> Net.setHeader(r, h, vb),
                        KeyProbes.headerReflectable(h) ? ta : null, KeyProbes.headerReflectable(h) ? tb : null);
            }
        }

        /** Tests one dimension; when A cannot be stored, retries once with the sides swapped. */
        void dim(String name, String probe, UnaryOperator<HttpRequest> ma, UnaryOperator<HttpRequest> mb,
                 String tokA, String tokB) {
            Attempt at = attempt(ma, mb, tokA);
            String swapped = "";
            if (!at.stored()) {
                Attempt sw = attempt(mb, ma, tokB);
                if (sw.stored()) {
                    at = sw;
                    swapped = " (sides swapped: A could not be cached)";
                }
            }
            Dim d = new Dim(name, at.key(), at.reflected(), at.why());
            dims.add(d);
            String result = d.key() == Key.UNKEYED && d.reflected() ? "UNKEYED + REFLECTED" : d.key().name();
            String detail = at.why() + swapped
                    + (d.reflected() ? " — the value from A appears in the cached body served for B" : "");
            Color c = d.key() == Key.UNKEYED ? (d.reflected() ? ResultsTable.RED : ResultsTable.YELLOW) : null;
            table.add(new Object[]{counter.incrementAndGet(), url, name, probe, result, mode.confidence, detail}, c, at.msgs());
            if (d.key() == Key.UNKEYED) unkeyedCount.incrementAndGet();
            if (d.key() == Key.UNKEYED && d.reflected()) {
                reflectedCount.incrementAndGet();
                if (s.issues()) reportReflected(d, probe, at);
            }
            updateStats();
        }

        Attempt attempt(UnaryOperator<HttpRequest> ma, UnaryOperator<HttpRequest> mb, String tokA) {
            String v = tok();
            HttpRequest a = bust(ma.apply(req), v);
            HttpRequest b = bust(mb.apply(req), v);
            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            Shot a1 = send(a);
            ageGap();
            Shot a2 = send(a);
            msgs.put("A1: prime", a1.rr());
            msgs.put("A2: repeat (must be HIT)", a2.rr());
            State s1 = first(a1), s2 = state(a2, a1);
            if (s1 == State.HIT || s2 != State.HIT) {
                return new Attempt(Key.UNKNOWN, false, Profile.explain(s1, s2, State.NONE, State.NONE), msgs,
                        a1.rr(), null, false);
            }
            Shot bs = send(b);
            State sb = state(bs, a1);
            if (sb == State.HIT) {
                boolean refl = tokA != null && bs.body().contains(tokA);
                HttpRequestResponse bm = refl ? Issues.markResponse(bs.rr(), tokA) : bs.rr();
                msgs.put("B: probe (HIT)", bm);
                return new Attempt(Key.UNKEYED, refl, Profile.explain(s1, s2, sb, State.NONE), msgs,
                        refl ? Issues.markResponse(a1.rr(), tokA) : a1.rr(), bm, true);
            }
            msgs.put("B: probe (" + sb + ")", bs.rr());
            Shot a3 = send(a);
            State s3 = state(a3, a1);
            msgs.put("A3: re-check (" + s3 + ")", a3.rr());
            return new Attempt(Profile.decide(s1, s2, sb, s3), false, Profile.explain(s1, s2, sb, s3), msgs,
                    a1.rr(), bs.rr(), true);
        }

        // ---------------------------------------------------------- 3. TTL

        String ttl() {
            long declared = CacheOracle.declaredTtl(baseline.headers());
            String decl = declared >= 0 ? "declared " + declared + " s (Cache-Control)" : "no max-age / s-maxage declared";
            int[] w = s.waits();
            if (w.length == 0) {
                table.add(new Object[]{counter.incrementAndGet(), url, TTL, "(no re-checks configured)",
                        declared >= 0 ? declared + " s (declared)" : "unknown", mode.confidence, decl}, null, null);
                return declared >= 0 ? declared + " s declared" : null;
            }
            String v = tok();
            HttpRequest p = bust(req, v);
            Shot prime = send(p);
            long t0 = System.currentTimeMillis();
            List<State> states = new ArrayList<>();
            LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
            msgs.put("Prime", prime.rr());
            long lastAge = -1;
            for (int sec : w) {
                long due = t0 + sec * 1000L - System.currentTimeMillis();
                if (due > 0) Workers.sleep(due);
                Shot x = send(p);
                State st = state(x, prime);
                states.add(st);
                msgs.put("After " + sec + " s (" + st + ")", x.rr());
                if (st == State.HIT) lastAge = CacheOracle.age(x.headers());
                if (st != State.HIT) break;
            }
            int[] used = new int[states.size()];
            System.arraycopy(w, 0, used, 0, used.length);
            long[] bounds = Profile.ttlBounds(used, states.toArray(new State[0]));
            String text = Profile.ttlText(bounds);
            StringBuilder probe = new StringBuilder("re-checked after");
            for (int i = 0; i < used.length; i++) probe.append(i == 0 ? " " : ", ").append(used[i]).append(" s: ").append(states.get(i));
            String detail = "observed TTL " + text + "; " + decl + (lastAge >= 0 ? "; Age on the last HIT: " + lastAge + " s" : "");
            table.add(new Object[]{counter.incrementAndGet(), url, TTL, probe.toString(), text, mode.confidence, detail}, null, msgs);
            return text + (declared >= 0 ? " (declared " + declared + " s)" : "");
        }

        // ---------------------------------------------------------- 4. sibling paths

        void siblings() {
            String baseBody = baseline.body();
            for (String[] sib : KeyProbes.siblings(req.path(), tok())) {
                HttpRequest r = req.withPath(sib[1]);
                Shot s1 = send(r);
                ageGap();
                Shot s2 = send(r);
                boolean sameContent = s2.status() == 200 && sameContent(baseBody, s2.body());
                String result;
                if (!Net.ok(s2.rr())) {
                    result = "UNKNOWN";
                } else if (mode.low()) {
                    // A body/timing oracle is only meaningful for the endpoint's own (dynamic) content.
                    State st = state(s2, s1);
                    result = !sameContent ? "UNKNOWN" : st == State.HIT ? "CACHED" : "NOT CACHED";
                } else {
                    State st = CacheOracle.stateFor(mode, s2.headers());
                    result = st == State.HIT ? "CACHED" : "NOT CACHED";
                }
                String detail = "status " + s2.status() + (sameContent ? "; serves the endpoint's content" : "; different content")
                        + ("CACHED".equals(result) && sameContent
                            ? " — the endpoint's response is stored under this path (relevant for web cache deception if it is user-specific)" : "");
                LinkedHashMap<String, HttpRequestResponse> msgs = new LinkedHashMap<>();
                msgs.put("First request", s1.rr());
                msgs.put("Repeat", s2.rr());
                Color c = "CACHED".equals(result) && sameContent ? ResultsTable.YELLOW : null;
                table.add(new Object[]{counter.incrementAndGet(), url, "Path: " + sib[0], sib[1], result, mode.confidence, detail}, c, msgs);
            }
        }

        // ---------------------------------------------------------- issues

        AuditIssueConfidence confidence() {
            return mode != null && mode.low() ? AuditIssueConfidence.TENTATIVE : AuditIssueConfidence.FIRM;
        }

        void reportReflected(Dim d, String probe, Attempt at) {
            String detail = "The input <b>" + Text.html(d.name()) + "</b> is <b>not part of the cache key</b> of <b>"
                    + Text.html(url) + "</b>, yet its value is <b>reflected in the cached response</b>.<br><br>"
                    + "CacheKey Mapper primed an isolated cache entry (own cache-buster: " + Text.html(buster.label)
                    + ") with value A and then requested the same entry with value B (" + Issues.code(probe)
                    + "). The cache answered B with the stored copy that still contains A. Any request that sets this "
                    + "input therefore decides what later visitors of the same cache key receive.<br><br>"
                    + "Cache oracle: " + Text.html(mode.label) + " (" + mode.confidence + " confidence). No real cache entry "
                    + "was modified; the evidence requests carry the cache-buster.";
            try {
                api.siteMap().add(Issues.issue(
                        "Unkeyed input reflected in a cached response (CacheKey Mapper)",
                        detail,
                        "Include every input that influences the response in the cache key (for headers: list them in "
                            + "<code>Vary</code> or the CDN cache-key configuration), or stop the application from using "
                            + "inputs the cache ignores. Strip unneeded headers and parameters at the edge.",
                        "Web caches store responses under a cache key, usually host, path and part of the query. Inputs "
                            + "outside the key that still change the response let one request decide the content served to "
                            + "everyone who shares the key (web cache poisoning). The profile shows which inputs this cache "
                            + "ignores.",
                        at.aRr(), AuditIssueSeverity.MEDIUM, confidence(),
                        at.aRr(), at.bRr()));
            } catch (RuntimeException e) {
                issueFailed(e);
            }
        }

        void reportProfile(String summary) {
            StringBuilder rows = new StringBuilder("<table><tr><th>Dimension</th><th>Result</th></tr>");
            for (Dim d : dims) {
                rows.append("<tr><td>").append(Text.html(d.name())).append("</td><td>")
                        .append(d.key()).append(d.reflected() ? " + REFLECTED" : "").append("</td></tr>");
            }
            rows.append("</table>");
            String detail = "Cache key profile of <b>" + Text.html(url) + "</b>, measured with isolated probes ("
                    + Text.html(buster.label) + "; oracle: " + Text.html(mode.label) + ").<br><br>"
                    + Text.html(summary) + "<br><br>" + rows;
            try {
                api.siteMap().add(Issues.issue(
                        "Web cache key profile (CacheKey Mapper)",
                        detail,
                        "No action is needed for the profile itself. Review unkeyed inputs: any that influence the "
                            + "response should be added to the cache key or ignored by the application.",
                        "Knowing exactly which inputs a cache keys on is the basis for assessing web cache poisoning, "
                            + "cache deception and cache-key normalisation issues.",
                        baseline.rr(), AuditIssueSeverity.INFORMATION, confidence(), baseline.rr()));
            } catch (RuntimeException e) {
                issueFailed(e);
            }
        }
    }

    /** Same page apart from numbers (counters, timestamps, nonces). */
    static boolean sameContent(String a, String b) {
        return Similarity.score(a.replaceAll("\\d+", "0"), b.replaceAll("\\d+", "0")) >= 0.9;
    }

    /** Burp issues need Burp Suite Professional; the result stays in the table either way. */
    private void issueFailed(RuntimeException e) {
        api.logging().logToError(TAB + ": could not add the issue to Burp (issues need Burp Suite Professional; "
                + "the result is still in the CacheKey Mapper table): " + e);
    }

    private void addRow(String url, String dim, String probe, String result, String conf, String detail,
                        Color color, LinkedHashMap<String, HttpRequestResponse> msgs) {
        ResultsTable table = this.table;
        if (table == null) return;
        table.add(new Object[]{counter.incrementAndGet(), url, dim, probe, result, conf, detail}, color, msgs);
    }

    private void updateStats() {
        Ui.later(() -> stats.setText("Profiled: " + profiled.get() + " | Unkeyed inputs: " + unkeyedCount.get()
                + " | Unkeyed + reflected: " + reflectedCount.get()));
    }

    private void log(String s) { api.logging().logToOutput(TAB + ": " + s); }

    private static String stack(Throwable t) {
        java.io.StringWriter w = new java.io.StringWriter();
        t.printStackTrace(new java.io.PrintWriter(w));
        return w.toString();
    }

    static boolean profilable(HttpRequest req) {
        return req != null && req.method().toUpperCase(Locale.ROOT).equals("GET");
    }

    private final class Menu implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            List<HttpRequestResponse> sel = new ArrayList<>(event.selectedRequestResponses());
            event.messageEditorRequestResponse().ifPresent(m -> sel.add(m.requestResponse()));
            List<HttpRequestResponse> gets = new ArrayList<>();
            for (HttpRequestResponse rr : sel) if (rr != null && profilable(rr.request())) gets.add(rr);
            if (gets.isEmpty()) return List.of();
            JMenuItem item = new JMenuItem(MENU + " (" + gets.size() + ")");
            item.addActionListener(e -> {
                Settings s = snapshot();
                for (HttpRequestResponse rr : gets) {
                    Workers.run(api, pool, () -> profile(rr, s));
                }
            });
            return List.of(item);
        }
    }
}
