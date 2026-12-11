package io.github.begdebekir.burp.cachekeymapper;

import io.github.begdebekir.burp.cachekeymapper.CacheOracle.State;

import java.util.ArrayList;
import java.util.List;

/** Pure verdict logic for one key dimension, TTL estimation and the profile summary. */
public final class Profile {
    private Profile() {}

    /** Verdict for one key dimension. */
    public enum Key { KEYED, UNKEYED, UNKNOWN }

    /** One dimension's outcome. {@code reflected} = the HIT for side B carried side A's value. */
    public record Dim(String name, Key key, boolean reflected, String why) {}

    /**
     * The probe protocol, with a fresh cache-buster: A1 primes with value A, A2 repeats A and must be a HIT (the entry
     * is stored), B asks with value B — a HIT means the input is not part of the key — and, after a MISS, A3 repeats A
     * and must still be a HIT, which proves B missed because of the key and not because the entry vanished.
     */
    public static Key decide(State a1, State a2, State b, State a3) {
        if (a1 == State.HIT) return Key.UNKNOWN;             // fresh buster already cached: cannot attribute
        if (a2 != State.HIT) return Key.UNKNOWN;             // the primed entry was not stored
        if (b == State.HIT) return Key.UNKEYED;
        if (b == State.MISS && a3 == State.HIT) return Key.KEYED;
        return Key.UNKNOWN;
    }

    /** Why {@link #decide} reached its verdict, in words. */
    public static String explain(State a1, State a2, State b, State a3) {
        if (a1 == State.HIT) return "the first request with a fresh cache-buster was already a HIT";
        if (a2 != State.HIT) return "the primed response was not stored (repeat was " + a2 + ")";
        if (b == State.HIT) return "B was served from the entry primed with A";
        if (b == State.MISS && a3 == State.HIT) return "B was a MISS while A was still cached";
        if (b == State.MISS) return "B was a MISS but A's entry had gone when re-checked (" + a3 + ")";
        return "B's cache state could not be read";
    }

    /**
     * TTL bounds in seconds from re-requests of one primed entry after increasing waits: {lo, hi}, hi = -1 when every
     * check was still a HIT (TTL above lo). Null when no check ran or the oracle could not tell.
     */
    public static long[] ttlBounds(int[] waits, State[] states) {
        if (waits == null || states == null || waits.length == 0 || states.length == 0) return null;
        long lo = 0;
        for (int i = 0; i < Math.min(waits.length, states.length); i++) {
            if (states[i] == State.HIT) lo = waits[i];
            else if (states[i] == State.MISS) return new long[]{lo, waits[i]};
            else return null;
        }
        return new long[]{lo, -1};
    }

    public static String ttlText(long[] b) {
        if (b == null) return "unknown";
        if (b[1] < 0) return "> " + b[0] + " s";
        if (b[0] == 0) return "< " + b[1] + " s";
        return b[0] + "–" + b[1] + " s";
    }

    /** One-line key profile: what is keyed, unkeyed, undetermined, plus TTL. */
    public static String summary(List<Dim> dims, String ttl) {
        List<String> keyed = new ArrayList<>(), unkeyed = new ArrayList<>(), unknown = new ArrayList<>();
        for (Dim d : dims) {
            switch (d.key()) {
                case KEYED -> keyed.add(d.name());
                case UNKEYED -> unkeyed.add(d.name() + (d.reflected() ? " (REFLECTED)" : ""));
                default -> unknown.add(d.name());
            }
        }
        StringBuilder sb = new StringBuilder();
        sb.append("Keyed: ").append(keyed.isEmpty() ? "none" : String.join(", ", keyed));
        sb.append(". Unkeyed: ").append(unkeyed.isEmpty() ? "none" : String.join(", ", unkeyed));
        if (!unknown.isEmpty()) sb.append(". Undetermined: ").append(String.join(", ", unknown));
        if (ttl != null) sb.append(". TTL: ").append(ttl);
        return sb.append('.').toString();
    }

    /** Dimensions that are a risk: unkeyed AND reflected in the cached body. */
    public static List<Dim> risky(List<Dim> dims) {
        List<Dim> out = new ArrayList<>();
        for (Dim d : dims) if (d.key() == Key.UNKEYED && d.reflected()) out.add(d);
        return out;
    }
}
