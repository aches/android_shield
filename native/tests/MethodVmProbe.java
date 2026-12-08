import com.appshield.runtime.ShieldVm;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Random;

public final class MethodVmProbe {
    private static int assertions;
    static String program(int stack, int locals, int seed, int[]... instructions) {
        ByteBuffer bytes = ByteBuffer.allocate(20 + instructions.length * 12).order(ByteOrder.LITTLE_ENDIAN);
        bytes.putInt(0x41535631).putInt(stack).putInt(locals).putInt(instructions.length).putInt(seed);
        int index = 0;
        for (int[] instruction : instructions) for (int value : instruction) {
            int x = seed + 0x9e3779b9 * (++index);
            x = (x ^ (x >>> 16)) * 0x7feb352d;
            x = (x ^ (x >>> 15)) * 0x846ca68b;
            bytes.putInt(value ^ x ^ (x >>> 16));
        }
        char[] hex = new char[bytes.capacity() * 2];
        char[] digits = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.capacity(); i++) { hex[i * 2] = digits[(bytes.array()[i] >>> 4) & 15]; hex[i * 2 + 1] = digits[bytes.array()[i] & 15]; }
        return new String(hex);
    }
    static void equal(int expected, int actual) { assertions++; if (expected != actual) throw new AssertionError(expected + " != " + actual); }
    static void rejects(Class<? extends Throwable> type, Runnable operation) {
        assertions++;
        try { operation.run(); } catch (Throwable error) { if (type.isInstance(error)) return; throw new AssertionError(error); }
        throw new AssertionError("Expected " + type.getName());
    }
    public static void main(String[] args) {
        Random random = new Random(1234567);
        for (int op = 10; op <= 21; op++) {
            if (op == 15) continue;
            String code = program(2, 2, op * 9999, new int[]{2, 0, 0}, new int[]{2, 1, 0}, new int[]{op, 0, 0}, new int[]{50, 0, 0});
            for (int i = 0; i < 2000; i++) {
                int a = i == 0 ? Integer.MIN_VALUE : i == 1 ? -1 : random.nextInt();
                int b = i == 0 ? -1 : i == 1 ? 32 : random.nextInt();
                if (b == 0) b = 1;
                int expected;
                switch(op) {
                    case 10: expected = a + b; break;
                    case 11: expected = a - b; break;
                    case 12: expected = a * b; break;
                    case 13: expected = a / b; break;
                    case 14: expected = a % b; break;
                    case 16: expected = a << b; break;
                    case 17: expected = a >> b; break;
                    case 18: expected = a >>> b; break;
                    case 19: expected = a & b; break;
                    case 20: expected = a | b; break;
                    default: expected = a ^ b;
                }
                equal(expected, ShieldVm.execute(code, new int[]{a, b}));
            }
            if (op == 13 || op == 14) rejects(ArithmeticException.class, () -> ShieldVm.execute(code, new int[]{42, 0}));
        }
        for (int op : new int[]{15, 22, 23, 24}) {
            String code = program(1, 1, op, new int[]{2, 0, 0}, new int[]{op, 0, 0}, new int[]{50, 0, 0});
            for (int i = 0; i < 2000; i++) {
                int a = random.nextInt();
                equal(op == 15 ? -a : op == 22 ? (byte)a : op == 23 ? (char)a : (short)a, ShieldVm.execute(code, new int[]{a}));
            }
        }
        for (int op = 31; op <= 42; op++) {
            boolean binary = op >= 37;
            int condition = binary ? op - 37 : op - 31;
            String code = binary
                ? program(2, 2, op, new int[]{2, 0, 0}, new int[]{2, 1, 0}, new int[]{op, 5, 0}, new int[]{1, 0, 0}, new int[]{50, 0, 0}, new int[]{1, 1, 0}, new int[]{50, 0, 0})
                : program(1, 1, op, new int[]{2, 0, 0}, new int[]{op, 4, 0}, new int[]{1, 0, 0}, new int[]{50, 0, 0}, new int[]{1, 1, 0}, new int[]{50, 0, 0});
            for (int a : new int[]{Integer.MIN_VALUE, -1, 0, 1, Integer.MAX_VALUE}) for (int b : new int[]{Integer.MIN_VALUE, -1, 0, 1, Integer.MAX_VALUE}) {
                int right = binary ? b : 0;
                boolean expected = condition == 0 ? a == right : condition == 1 ? a != right : condition == 2 ? a < right : condition == 3 ? a >= right : condition == 4 ? a > right : a <= right;
                equal(expected ? 1 : 0, ShieldVm.execute(code, binary ? new int[]{a, b} : new int[]{a}));
            }
        }
        String loop = program(2, 2, 0x80000000, new int[]{1, 0, 0}, new int[]{3, 1, 0}, new int[]{2, 0, 0}, new int[]{36, 11, 0},
            new int[]{2, 1, 0}, new int[]{2, 0, 0}, new int[]{10, 0, 0}, new int[]{3, 1, 0}, new int[]{4, 0, -1}, new int[]{30, 2, 0}, new int[]{1, 999, 0}, new int[]{2, 1, 0}, new int[]{50, 0, 0});
        equal(5050, ShieldVm.execute(loop, new int[]{100}));
        equal(7, ShieldVm.execute(program(2, 0, 1, new int[]{1, 7, 0}, new int[]{6, 0, 0}, new int[]{5, 0, 0}, new int[]{50, 0, 0}), new int[0]));
        rejects(IllegalStateException.class, () -> ShieldVm.execute(null, new int[0]));
        rejects(IllegalStateException.class, () -> ShieldVm.execute(loop, null));
        rejects(IllegalStateException.class, () -> ShieldVm.execute(loop, new int[257]));
        rejects(IllegalStateException.class, () -> ShieldVm.execute("00", new int[0]));
        rejects(IllegalStateException.class, () -> ShieldVm.execute("z" + loop.substring(1), new int[0]));
        rejects(IllegalStateException.class, () -> ShieldVm.execute(program(1, 0, 1, new int[]{50, 0, 0}), new int[0]));
        rejects(IllegalStateException.class, () -> ShieldVm.execute(program(1, 0, 1, new int[]{1, 1, 0}, new int[]{1, 2, 0}), new int[0]));
        rejects(IllegalStateException.class, () -> ShieldVm.execute(program(1, 0, 1, new int[]{30, 3, 0}), new int[0]));
        rejects(IllegalStateException.class, () -> ShieldVm.execute(program(1, 0, 1, new int[]{99, 0, 0}), new int[0]));
        rejects(IllegalStateException.class, () -> ShieldVm.execute(program(1, 0, 1, new int[]{30, 0, 0}), new int[0]));
        System.out.println("JNI method VM assertions=" + assertions);
    }
}
