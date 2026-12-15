# The JVM compiles a program, and its threads and collectors run it.
. /libexec/apps/setup.sh
cat > /tmp/Churn.java <<'J'
import java.util.*;
import java.util.concurrent.*;

public class Churn {
    static long churn(int seed) {
        var kept = new ArrayDeque<byte[]>();
        long sum = 0;
        for (int round = 0; round < 20_000; round++) {
            var block = new byte[1024 + (round + seed) % 4096];
            block[0] = (byte) round;
            kept.add(block);
            if (kept.size() > 500) {
                sum += kept.remove()[0] & 0xff;
            }
        }
        return sum;
    }

    public static void main(String[] args) throws Exception {
        long wanted = churn(0);
        try (var threads = Executors.newFixedThreadPool(8)) {
            var sums = new ArrayList<Future<Long>>();
            for (int seed = 0; seed < 8; seed++) {
                int own = seed;
                sums.add(threads.submit(() -> churn(own)));
            }
            for (var sum : sums) {
                if (sum.get() != wanted) throw new AssertionError(sum.get() + " and " + wanted);
            }
        }
        System.out.println("churned");
    }
}
J
for collector in Serial Parallel G1 Z; do
    out=$(java -Xmx256m -XX:+Use${collector}GC /tmp/Churn.java) || fail "$collector: $out"
    [ "$out" = churned ] || fail "$collector: $out"
done
