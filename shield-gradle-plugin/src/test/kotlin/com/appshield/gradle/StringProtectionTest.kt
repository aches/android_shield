package com.appshield.gradle

import com.appshield.fixture.StringFixture
import com.appshield.fixture.MessageLog
import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import org.objectweb.asm.ClassReader
import org.objectweb.asm.ClassWriter
import org.objectweb.asm.Opcodes
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.util.CheckClassAdapter
import java.io.PrintWriter
import java.io.StringWriter

class StringProtectionTest {
    private val original = javaClass.getResourceAsStream("/com/appshield/fixture/StringFixture.class")!!.readBytes()
    private val key = "42".repeat(32)
    private val seed = "17".repeat(32)

    @Test fun `library Kotlin constants retain the compiler ABI and explicitly report preservation`() {
        val original = javaClass.getResourceAsStream("/com/appshield/fixture/KotlinConstants.class")!!.readBytes()
        val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        var records = emptyList<Map<String, Any>>()
        val transformer = ShieldStringTransformer(writer, key, seed, "test-task", ":rules", recordSink = { _, values -> records = values })
        transformer.preserveKotlinConstants = true
        ClassReader(original).accept(transformer, 0)
        val node = ClassNode()
        val bytes = writer.toByteArray()
        ClassReader(bytes).accept(node, 0)
        assertEquals("KOTLIN_COMPILE_TIME_VALUE", node.fields.single { it.name == "isSwitchEnabled" }.value)
        assertTrue(records.any { it["reason"] == "KOTLIN_COMPILE_TIME_CONSTANT" })
        assertFalse(bytes.toString(Charsets.ISO_8859_1).contains("KOTLIN_RUNTIME_VALUE"))
        val type = object : ClassLoader(javaClass.classLoader) {
            fun loadFixture(): Class<*> = defineClass("com.appshield.fixture.KotlinConstants", bytes, 0, bytes.size)
        }.loadFixture()
        assertEquals("KOTLIN_RUNTIME_VALUE", type.getMethod("runtimeMessage").invoke(type.getField("INSTANCE").get(null)))
    }

    private fun transform(bytes: ByteArray, legacyAndroid: Boolean = false, sink: (String, List<Map<String, Any>>) -> Unit = { _, _ -> }): ByteArray {
        val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        ClassReader(bytes).accept(ShieldStringTransformer(writer, key, seed, "test-task", ":app",
            listOf("com/appshield/fixture/StringFixture#compatibility()Ljava/lang/String;"), legacyAndroid = legacyAndroid, recordSink = sink), 0)
        return writer.toByteArray()
    }

    @ParameterizedTest @ValueSource(booleans = [false, true])
    fun `AES bytecode preserves literals constant fields early static reads switch and intern identity`(legacyAndroid: Boolean) {
        val transformed = transform(original, legacyAndroid)
        val diagnostics = StringWriter()
        CheckClassAdapter.verify(ClassReader(transformed), false, PrintWriter(diagnostics))
        assertEquals("", diagnostics.toString())
        val type = object : ClassLoader(javaClass.classLoader) {
            fun loadFixture(): Class<*> = defineClass("com.appshield.fixture.StringFixture", transformed, 0, transformed.size)
        }.loadFixture()
        assertEquals(StringFixture.SECRET, type.getField("SECRET").get(null))
        assertEquals(StringFixture.EARLY, type.getField("EARLY").get(null))
        assertEquals("instance-field-secret", type.getField("instanceConstant").get(type.getDeclaredConstructor().newInstance()))
        assertSame(StringFixture.SECRET, type.getMethod("literal").invoke(null))
        assertSame(StringFixture.CODE_UNITS, type.getMethod("units").invoke(null))
        assertEquals("", type.getMethod("empty").invoke(null))
        assertEquals(true, type.getMethod("identity").invoke(null))
        assertEquals(7, type.getMethod("choose", String::class.java).invoke(null, StringFixture.SECRET))
        assertEquals(9, type.getMethod("choose", String::class.java).invoke(null, "second"))
        assertEquals(-1, type.getMethod("choose", String::class.java).invoke(null, "missing"))
        assertFalse(transformed.toString(Charsets.ISO_8859_1).contains(StringFixture.SECRET))
        assertTrue(transformed.toString(Charsets.ISO_8859_1).contains("preserved-reflection-name"))
    }

    @Test fun `module master key is absent from transformed code and old decoder calls disappear`() {
        val bytes = transform(original)
        assertFalse(bytes.toString(Charsets.ISO_8859_1).contains(key))
        val node = ClassNode()
        ClassReader(bytes).accept(node, 0)
        val calls = node.methods.flatMap { it.instructions.toArray().filterIsInstance<org.objectweb.asm.tree.MethodInsnNode>() }
            .filter { it.owner == "com/appshield/runtime/ShieldStrings" }
        assertTrue(calls.isNotEmpty())
        val polymorphic = setOf("decodeLongs", "decodeXor", "decodeSub", "decodeChunked")
        assertTrue(calls.all { it.name in polymorphic })
        assertTrue(calls.map { it.name }.toSet().size >= 3, "Expected multiple polymorphic decoder variants: ${calls.map { it.name }.toSet()}")
    }

    @Test fun `same materials produce deterministic bytecode and a second transform is idempotent`() {
        val first = transform(original)
        assertArrayEquals(first, transform(original))
        assertArrayEquals(first, transform(first))
    }

    @Test fun `declaration constants lose ConstantValue and records carry digests instead of secrets`() {
        var records = emptyList<Map<String, Any>>()
        val transformed = transform(original) { _, values -> records = values }
        val node = ClassNode()
        ClassReader(transformed).accept(node, 0)
        assertNull(node.fields.first { it.name == "SECRET" }.value)
        assertTrue(node.fields.first { it.name == "SECRET" }.access and Opcodes.ACC_FINAL != 0)
        assertTrue(records.any { it["status"] == "ENCRYPTED" && it["sha256Utf16Be"] is String })
        assertTrue(records.any { it["status"] == "PRESERVED" })
        assertFalse(shieldJson.toJson(records).contains(StringFixture.SECRET))
    }

    @Test fun `disabled strings option keeps literals and ConstantValue attributes`() {
        val writer = ClassWriter(0)
        val transformer = ShieldStringTransformer(writer, key, seed, "test-task", ":app")
        transformer.stringsEnabled = false
        ClassReader(original).accept(transformer, 0)
        val node = ClassNode()
        ClassReader(writer.toByteArray()).accept(node, 0)
        assertEquals(StringFixture.SECRET, node.fields.first { it.name == "SECRET" }.value)
        assertFalse(node.fields.any { it.name == "\$appshield\$v1" })
    }

    @Test fun `very long literal ciphertext is split without changing code units`() {
        val writer = ClassWriter(0)
        writer.visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/appshield/fixture/LongString", null, "java/lang/Object", null)
        writer.visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "value", "()Ljava/lang/String;", null, null).apply {
            visitCode(); visitLdcInsn("长".repeat(18000)); visitInsn(Opcodes.ARETURN); visitMaxs(1, 0); visitEnd()
        }
        writer.visitEnd()
        val transformed = transform(writer.toByteArray())
        val type = object : ClassLoader(javaClass.classLoader) {
            fun loadFixture(): Class<*> = defineClass("com.appshield.fixture.LongString", transformed, 0, transformed.size)
        }.loadFixture()
        assertEquals("长".repeat(18000), type.getMethod("value").invoke(null))
    }

    @Test fun `discarded logging calls keep argument evaluation and retain used return values`() {
        val originalLog = javaClass.getResourceAsStream("/com/appshield/fixture/LogFixture.class")!!.readBytes()
        val writer = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS)
        ClassReader(originalLog).accept(ShieldStringTransformer(writer, key, seed, "test-task", ":app",
            removeLogCalls = setOf("com/appshield/fixture/MessageLog.d(Ljava/lang/String;Ljava/lang/String;)I",
                "com/appshield/fixture/MessageLog.v(Ljava/lang/String;Ljava/lang/String;)V")), 0)
        val bytes = writer.toByteArray()
        val type = object : ClassLoader(javaClass.classLoader) {
            fun loadFixture(): Class<*> = defineClass("com.appshield.fixture.LogFixture", bytes, 0, bytes.size)
        }.loadFixture()
        MessageLog.calls = 0
        type.getMethod("unused").invoke(null)
        type.getMethod("voidCall").invoke(null)
        assertEquals(4, type.getField("evaluations").get(null))
        assertEquals(0, MessageLog.calls)
        assertEquals(11, type.getMethod("used").invoke(null))
        assertEquals(6, type.getField("evaluations").get(null))
        assertEquals(1, MessageLog.calls)
    }

    @Test fun `lifecycle guard injects secondary verification into Android entrypoints with valid frames`() {
        val raw = ClassWriter(0).apply {
            visit(Opcodes.V1_8, Opcodes.ACC_PUBLIC, "com/appshield/fixture/LifecycleSample", null, "java/lang/Object", null)
            visitMethod(Opcodes.ACC_PUBLIC, "onCreate", "(Landroid/os/Bundle;)V", null, null).apply {
                visitCode(); visitInsn(Opcodes.RETURN); visitMaxs(0, 2); visitEnd()
            }
            visitMethod(Opcodes.ACC_PUBLIC, "onReceive", "(Landroid/content/Context;Landroid/content/Intent;)V", null, null).apply {
                visitCode(); visitInsn(Opcodes.RETURN); visitMaxs(0, 3); visitEnd()
            }
            visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "onCreate", "()V", null, null).apply {
                visitCode(); visitInsn(Opcodes.RETURN); visitMaxs(0, 0); visitEnd()
            }
            visitEnd()
        }.toByteArray()
        val writer = ClassWriter(ClassWriter.COMPUTE_MAXS)
        var records = emptyList<Map<String, Any>>()
        val transformer = ShieldStringTransformer(writer, key, seed, "test-task", ":app", recordSink = { _, r -> records = r })
        transformer.lifecycleGuardEnabled = true
        ClassReader(raw).accept(transformer, 0)
        val node = ClassNode()
        ClassReader(writer.toByteArray()).accept(node, 0)
        val onCreateInsns = node.methods.single { it.name == "onCreate" && it.desc == "(Landroid/os/Bundle;)V" }.instructions.toArray()
        assertEquals(Opcodes.ALOAD, onCreateInsns[0].opcode)
        assertEquals(0, (onCreateInsns[0] as org.objectweb.asm.tree.VarInsnNode).`var`)
        assertEquals("verifyHost", (onCreateInsns[1] as org.objectweb.asm.tree.MethodInsnNode).name)
        val onReceiveInsns = node.methods.single { it.name == "onReceive" }.instructions.toArray()
        assertEquals(Opcodes.ALOAD, onReceiveInsns[0].opcode)
        assertEquals(1, (onReceiveInsns[0] as org.objectweb.asm.tree.VarInsnNode).`var`)
        assertEquals("verifyHost", (onReceiveInsns[1] as org.objectweb.asm.tree.MethodInsnNode).name)
        val staticOnCreate = node.methods.single { it.name == "onCreate" && it.desc == "()V" }.instructions.toArray()
        assertTrue(staticOnCreate.none { it is org.objectweb.asm.tree.MethodInsnNode })
        assertEquals(2, records.count { it["status"] == "LIFECYCLE_GUARDED" })
    }

    @Test fun `Java 17 StringConcatFactory invokedynamic templates encrypt recipe literals and preserve exact semantics`() {
        val bsm = org.objectweb.asm.Handle(
            Opcodes.H_INVOKESTATIC,
            "java/lang/invoke/StringConcatFactory",
            "makeConcatWithConstants",
            "(Ljava/lang/invoke/MethodHandles\$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;",
            false,
        )
        val raw = ClassWriter(ClassWriter.COMPUTE_FRAMES or ClassWriter.COMPUTE_MAXS).apply {
            visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "com/appshield/fixture/IndyConcatSample", null, "java/lang/Object", null)
            visitMethod(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC, "format",
                "(Ljava/lang/String;JZD[CLjava/lang/Object;)Ljava/lang/String;", null, null).apply {
                visitCode()
                visitVarInsn(Opcodes.ALOAD, 0)
                visitVarInsn(Opcodes.LLOAD, 1)
                visitVarInsn(Opcodes.ILOAD, 3)
                visitVarInsn(Opcodes.DLOAD, 4)
                visitVarInsn(Opcodes.ALOAD, 6)
                visitVarInsn(Opcodes.ALOAD, 7)
                visitInvokeDynamicInsn(
                    "makeConcatWithConstants",
                    "(Ljava/lang/String;JZD[CLjava/lang/Object;)Ljava/lang/String;",
                    bsm,
                    "https://secret.example/api/\u0001?len=\u0001&ok=\u0001&v=\u0001&arr=\u0001&extra=\u0002&obj=\u0001/图纸就绪",
                    "tag\u0001val",
                )
                visitInsn(Opcodes.ARETURN)
                visitMaxs(0, 0)
                visitEnd()
            }
            visitEnd()
        }.toByteArray()

        val transformed = transform(raw)
        val diagnostics = StringWriter()
        CheckClassAdapter.verify(ClassReader(transformed), false, PrintWriter(diagnostics))
        assertEquals("", diagnostics.toString())

        val utf8 = transformed.toString(Charsets.UTF_8)
        assertFalse(utf8.contains("secret.example"))
        assertFalse(utf8.contains("图纸就绪"))
        assertFalse(utf8.contains("tag\u0001val"))

        val type = object : ClassLoader(javaClass.classLoader) {
            fun loadFixture(): Class<*> = defineClass("com.appshield.fixture.IndyConcatSample", transformed, 0, transformed.size)
        }.loadFixture()
        val chars = charArrayOf('a', 'b')
        val actual = type.getMethod("format", String::class.java, Long::class.javaPrimitiveType,
            Boolean::class.javaPrimitiveType, Double::class.javaPrimitiveType, CharArray::class.java, Any::class.java)
            .invoke(null, "demo.dwg", 42L, true, 3.5, chars, null)
        // char[] must be formatted via String.valueOf((Object) chars), matching JVM StringConcatFactory semantics.
        assertEquals("https://secret.example/api/demo.dwg?len=42&ok=true&v=3.5&arr=${chars}&extra=tag\u0001val&obj=null/图纸就绪", actual)
        assertArrayEquals(transformed, transform(transformed))
    }
}
