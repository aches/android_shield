package com.appshield.gradle

import com.appshield.fixture.IntegerVmFixture
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.*
import org.objectweb.asm.util.CheckClassAdapter
import java.io.PrintWriter
import java.io.StringWriter
import java.lang.reflect.InvocationTargetException
import java.util.Random

class IntegerMethodCompilerTest {
    private fun fixture(): ClassNode = ClassNode().also { node ->
        ClassReader(javaClass.getResourceAsStream("/com/appshield/fixture/IntegerVmFixture.class")!!.readBytes()).accept(node, 0)
    }

    private fun loadTransformed(node: ClassNode): Class<*> {
        val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        node.accept(writer)
        val bytes = writer.toByteArray()
        val errors = StringWriter()
        CheckClassAdapter.verify(ClassReader(bytes), false, PrintWriter(errors))
        assertEquals("", errors.toString())
        return object : ClassLoader(javaClass.classLoader) {
            fun define(): Class<*> = defineClass(node.name.replace('/', '.'), bytes, 0, bytes.size)
        }.define()
    }

    @Test fun `Kotlin primitive method keeps behavior through real JNI`() {
        val node = ClassNode()
        ClassReader(javaClass.getResourceAsStream("/com/appshield/gradle/IntegerVmKotlinFixture.class")!!.readBytes()).accept(node, 0)
        val method = node.methods.single { it.name == "mix" }
        val compiled = IntegerMethodCompiler.compile(node.name, method, 718)
        assertNull(compiled.reason)
        IntegerMethodCompiler.rewrite(method, requireNotNull(compiled.programHex))
        val loaded = loadTransformed(node).getMethod("mix", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
        for (value in intArrayOf(Int.MIN_VALUE, Int.MAX_VALUE, -1, 0, 1, 456789)) for (rounds in 0..63) {
            assertEquals(IntegerVmKotlinFixture.mix(value, rounds), loaded.invoke(null, value, rounds))
        }
    }

    @Test fun `real JNI matches Java arithmetic branches loops and signed edge cases`() {
        val node = fixture()
        val supported = node.methods.filter { !it.name.startsWith("unsupported") && !it.name.startsWith("<") }
        supported.forEach { method ->
            val result = IntegerMethodCompiler.compile(node.name, method, 0x713592a1)
            assertNull(result.reason, method.name)
            IntegerMethodCompiler.rewrite(method, requireNotNull(result.programHex))
            assertFalse(method.instructions.toArray().any { it is JumpInsnNode || it.opcode == Opcodes.IMUL }, method.name)
            assertTrue(method.instructions.toArray().filterIsInstance<MethodInsnNode>().any { it.owner == "com/appshield/runtime/ShieldVm" })
        }
        val protected = loadTransformed(node)
        val random = Random(912371)
        val edge = intArrayOf(Int.MIN_VALUE, Int.MAX_VALUE, -1, 0, 1, 31, 32, 63, -32, 0x55555555)
        val pairs = edge.flatMap { left -> edge.map { right -> left to right } } + List(500) { random.nextInt() to random.nextInt() }
        for (name in listOf("mix", "arithmetic", "shifts", "divide", "remainder", "branch", "loop", "logic")) {
            val baseline = IntegerVmFixture::class.java.getMethod(name, Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
            val transformed = protected.getMethod(name, Int::class.javaPrimitiveType, Int::class.javaPrimitiveType)
            for ((left, right) in pairs) {
                val expected = runCatching { baseline.invoke(null, left, right) }
                if (expected.isSuccess) assertEquals(expected.getOrThrow(), transformed.invoke(null, left, right), "$name($left,$right)")
                else {
                    val error = assertThrows(InvocationTargetException::class.java) { transformed.invoke(null, left, right) }
                    assertEquals((expected.exceptionOrNull() as InvocationTargetException).cause!!.javaClass, error.cause!!.javaClass)
                }
            }
        }
        for (name in listOf("narrow", "booleanValue", "byteValue", "charValue", "shortValue")) {
            for (value in edge) assertEquals(IntegerVmFixture::class.java.getMethod(name, Int::class.javaPrimitiveType).invoke(null, value),
                protected.getMethod(name, Int::class.javaPrimitiveType).invoke(null, value), "$name($value)")
        }
        assertEquals(IntegerVmFixture.zeroArguments(), protected.getMethod("zeroArguments").invoke(null))
        val instance = protected.getDeclaredConstructor().newInstance()
        assertEquals(IntegerVmFixture().instance(Int.MIN_VALUE, 723), protected.getMethod("instance", Int::class.javaPrimitiveType, Int::class.javaPrimitiveType).invoke(instance, Int.MIN_VALUE, 723))
    }

    @Test fun `unsupported methods retain precise reasons and are not rewritten`() {
        val node = fixture()
        val reasons = mapOf("<init>" to "CONSTRUCTOR_OR_INITIALIZER", "unsupportedLong" to "UNSUPPORTED_SIGNATURE",
            "unsupportedCall" to "UNSUPPORTED_OPCODE_184", "unsupportedThis" to "UNSUPPORTED_OPCODE_25",
            "unsupportedArray" to "UNSUPPORTED_SIGNATURE", "unsupportedMonitor" to "UNSUPPORTED_METHOD_FLAGS",
            "unsupportedCatch" to "EXCEPTION_HANDLER")
        for ((name, reason) in reasons) {
            val method = node.methods.single { it.name == name }
            val original = method.instructions.toArray().map { it.opcode }
            val result = IntegerMethodCompiler.compile(node.name, method, 1)
            assertNull(result.programHex)
            assertEquals(reason, result.reason, name)
            assertEquals(original, method.instructions.toArray().map { it.opcode })
        }
        val invalid = MethodNode(Opcodes.ACC_STATIC, "bad", "()I", null, null).apply {
            instructions.add(InsnNode(Opcodes.IADD)); instructions.add(InsnNode(Opcodes.IRETURN)); maxStack = 2
        }
        assertEquals("INVALID_BYTECODE", IntegerMethodCompiler.compile(node.name, invalid, 1).reason)
    }

    @Test fun `program encoding is deterministic while seed changes byte representation`() {
        val node = fixture()
        val method = node.methods.single { it.name == "mix" }
        val first = IntegerMethodCompiler.compile(node.name, method, 12).programHex
        assertEquals(first, IntegerMethodCompiler.compile(node.name, method, 12).programHex)
        assertNotEquals(first, IntegerMethodCompiler.compile(node.name, method, 13).programHex)
    }

    @Test fun `long programs split constants and preserve labels separated by metadata and nop`() {
        val node = ClassNode().apply { version = Opcodes.V11; access = Opcodes.ACC_PUBLIC; name = "com/appshield/fixture/LargeVmFixture"; superName = "java/lang/Object" }
        val method = MethodNode(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "run", "()I", null, null)
        repeat(1500) { method.instructions.add(LdcInsnNode(it)); method.instructions.add(InsnNode(Opcodes.POP)) }
        val target = LabelNode()
        method.instructions.add(JumpInsnNode(Opcodes.GOTO, target))
        method.instructions.add(target); method.instructions.add(LineNumberNode(7, target)); method.instructions.add(InsnNode(Opcodes.NOP))
        method.instructions.add(LdcInsnNode(714)); method.instructions.add(InsnNode(Opcodes.IRETURN)); method.maxStack = 1
        val result = IntegerMethodCompiler.compile(node.name, method, Int.MIN_VALUE)
        assertNull(result.reason)
        assertTrue(requireNotNull(result.programHex).length > 65535)
        IntegerMethodCompiler.rewrite(method, result.programHex)
        node.methods.add(method)
        assertEquals(714, loadTransformed(node).getMethod("run").invoke(null))
    }
}
