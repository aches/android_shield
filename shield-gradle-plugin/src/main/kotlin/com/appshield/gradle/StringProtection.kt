package com.appshield.gradle

import com.android.build.api.instrumentation.AsmClassVisitorFactory
import com.android.build.api.instrumentation.ClassContext
import com.android.build.api.instrumentation.ClassData
import com.android.build.api.instrumentation.InstrumentationParameters
import com.google.gson.JsonParser
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.objectweb.asm.ClassVisitor
import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.commons.CodeSizeEvaluator
import org.objectweb.asm.tree.ClassNode
import org.objectweb.asm.tree.FieldInsnNode
import org.objectweb.asm.tree.IincInsnNode
import org.objectweb.asm.tree.InsnList
import org.objectweb.asm.tree.InsnNode
import org.objectweb.asm.tree.InvokeDynamicInsnNode
import org.objectweb.asm.tree.LdcInsnNode
import org.objectweb.asm.tree.MethodInsnNode
import org.objectweb.asm.tree.MethodNode
import org.objectweb.asm.tree.TypeInsnNode
import org.objectweb.asm.tree.VarInsnNode
import java.io.File
import java.nio.charset.StandardCharsets
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

interface ShieldInstrumentationParameters : InstrumentationParameters {
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE)
    val materialFile: RegularFileProperty
    @get:Input val includePackages: ListProperty<String>
    @get:Input val stringsEnabled: Property<Boolean>
    @get:Input val preserveKotlinConstants: Property<Boolean>
    @get:Input val minSdk: Property<Int>
    @get:Input val methodVmEnabled: Property<Boolean>
    @get:Input val methodVmSelectors: ListProperty<String>
    @get:Input val preservedSelectors: ListProperty<String>
    @get:Input val removeLogCalls: ListProperty<String>
    @get:Input val taskId: Property<String>
    @get:Input val modulePath: Property<String>
    @get:Internal val manifestDirectory: Property<String>
}

abstract class ShieldClassVisitorFactory : AsmClassVisitorFactory<ShieldInstrumentationParameters> {
    override fun isInstrumentable(classData: ClassData): Boolean {
        val name = classData.className
        return !name.startsWith("com.appshield.runtime.") && !name.startsWith("com.appshield.generated.") &&
            parameters.get().includePackages.get().any { name == it || name.startsWith("$it.") }
    }

    override fun createClassVisitor(classContext: ClassContext, nextClassVisitor: ClassVisitor): ClassVisitor {
        val params = parameters.get()
        val material = JsonParser.parseString(params.materialFile.get().asFile.readText()).asJsonObject
        return ShieldStringTransformer(nextClassVisitor, material["keyHex"].asString, material["nonceSeedHex"].asString,
            params.taskId.get(), params.modulePath.get(), params.preservedSelectors.get(), params.removeLogCalls.get().toSet(), params.minSdk.get() < 21) { name, records ->
            File(params.manifestDirectory.get(), "$name.json").apply {
                parentFile.mkdirs()
                writeText(shieldJson.toJson(mapOf("module" to params.modulePath.get(), "className" to name.replace('/', '.'), "records" to records)))
            }
        }.also {
            it.lifecycleGuardEnabled = true
            it.methodVmEnabled = params.methodVmEnabled.get()
            it.methodVmSelectors = params.methodVmSelectors.get()
            it.preserveKotlinConstants = params.preserveKotlinConstants.get()
            it.stringsEnabled = params.stringsEnabled.get() && params.includePackages.get().any { prefix ->
            classContext.currentClassData.className.let { name -> name == prefix || name.startsWith("$prefix.") }
        } }
    }
}

/** Tree buffering preserves declaration order and permits ConstantValue conversion before clinit. */
internal class ShieldStringTransformer(
    private val next: ClassVisitor,
    private val keyHex: String,
    seedHex: String,
    private val taskId: String,
    private val modulePath: String,
    private val preservedSelectors: List<String> = emptyList(),
    private val removeLogCalls: Set<String> = emptySet(),
    private val legacyAndroid: Boolean = false,
    private val recordSink: (String, List<Map<String, Any>>) -> Unit = { _, _ -> },
) : ClassNode(Opcodes.ASM9) {
    var stringsEnabled: Boolean = true
    var lifecycleGuardEnabled: Boolean = false
    var preserveKotlinConstants: Boolean = false
    var methodVmEnabled: Boolean = false
    var methodVmSelectors: List<String> = listOf("*")
    private val key = keyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    private val nonceSeed = seedHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    override fun visitEnd() {
        super.visitEnd()
        val records = mutableListOf<Map<String, Any>>()
        // A marker field provides idempotence when an already instrumented class re-enters ASM.
        if (fields.any { it.name == "\$appshield\$v1" }) { accept(next); return }
        val constantInitializers = InsnList()
        val kotlinConstants = preserveKotlinConstants && (visibleAnnotations.orEmpty() + invisibleAnnotations.orEmpty()).any { it.desc == "Lkotlin/Metadata;" }
        for (field in fields) {
            if (!stringsEnabled) continue
            val value = field.value as? String ?: continue
            val location = "$name#${field.name}:${field.desc}"
            if (preservedSelectors.any { matchesSelector(it, location) }) {
                records += mapOf("location" to location, "status" to "PRESERVED", "reason" to "PRESERVE_STRING")
                continue
            }
            if (kotlinConstants && field.access and (Opcodes.ACC_STATIC or Opcodes.ACC_FINAL) == (Opcodes.ACC_STATIC or Opcodes.ACC_FINAL)) {
                // Library bytecode is also Kotlin's compilation ABI. Its metadata still declares const;
                // removing ConstantValue makes downstream Kotlin IR try to interpret a nonexistent getter.
                records += mapOf("location" to location, "status" to "PRESERVED", "reason" to "KOTLIN_COMPILE_TIME_CONSTANT")
                continue
            }
            field.value = null
            if (field.access and Opcodes.ACC_STATIC != 0) {
                constantInitializers.add(encryptedInstructions(value, location, records))
                constantInitializers.add(FieldInsnNode(Opcodes.PUTSTATIC, name, field.name, field.desc))
            } else records += mapOf("location" to location, "status" to "CONSTANT_ATTRIBUTE_REMOVED")
        }
        for (method in methods) {
            val location = "$name#${method.name}${method.desc}"
            val vmSeed = Mac.getInstance("HmacSHA256").run {
                init(SecretKeySpec(nonceSeed, "HmacSHA256"))
                ByteBuffer.wrap(doFinal("vm:$taskId:$modulePath:$location".toByteArray(StandardCharsets.UTF_8))).int
            }
            val candidate = IntegerMethodCompiler.compile(name, method, vmSeed)
            val selected = methodVmSelectors.any { selector ->
                val normalized = selector.replace('.', '/')
                when {
                    normalized.endsWith("*") -> location.startsWith(normalized.dropLast(1))
                    '#' !in normalized -> name == normalized
                    else -> location == normalized
                }
            }
            if (methodVmEnabled && selected && candidate.programHex == null && methodVmSelectors.any {
                '#' in it && !it.endsWith("*") && it.replace('.', '/') == location
            }) error("VM_METHOD_UNSUPPORTED: $location: ${candidate.reason}")
            if (methodVmEnabled && selected && candidate.programHex != null) {
                IntegerMethodCompiler.rewrite(method, candidate.programHex)
                records += mapOf("location" to location, "status" to "VM_PROTECTED", "protocolVersion" to 1,
                    "programSha256" to sha256(candidate.programHex.toByteArray(StandardCharsets.US_ASCII)))
                continue
            }
            records += mapOf("location" to location, "status" to if (candidate.programHex == null) "VM_SKIPPED" else if (methodVmEnabled) "VM_NOT_SELECTED" else "VM_ELIGIBLE",
                "reason" to (candidate.reason ?: if (methodVmEnabled) "NOT_SELECTED" else "DISABLED"))
            if (preservedSelectors.any { matchesSelector(it, location) }) {
                records += mapOf("location" to location, "status" to "PRESERVED", "reason" to "PRESERVE_STRING")
            } else {
                var instructionIndex = 0
                var tempBaseLocal = -1
                for (instruction in method.instructions.toArray()) {
                    if (stringsEnabled && instruction is LdcInsnNode && instruction.cst is String) {
                        method.instructions.insertBefore(instruction, encryptedInstructions(instruction.cst as String, "$location@$instructionIndex", records))
                        method.instructions.remove(instruction)
                    } else if (stringsEnabled && instruction is InvokeDynamicInsnNode &&
                        instruction.bsm.owner == "java/lang/invoke/StringConcatFactory" &&
                        instruction.bsm.name == "makeConcatWithConstants") {
                        val recipe = instruction.bsmArgs?.firstOrNull() as? String
                        val argTypes = Type.getArgumentTypes(instruction.desc)
                        val extraConstants = if (instruction.bsmArgs != null && instruction.bsmArgs.size > 1) instruction.bsmArgs.copyOfRange(1, instruction.bsmArgs.size) else emptyArray()
                        if (recipe != null && recipe.any { it != '\u0001' } &&
                            recipe.count { it == '\u0001' } == argTypes.size &&
                            recipe.count { it == '\u0002' } == extraConstants.size &&
                            extraConstants.all { it is String || it is Number || it is Boolean || it is Char }) {
                            if (tempBaseLocal < 0) {
                                var highest = (if (method.access and Opcodes.ACC_STATIC == 0) 1 else 0) + Type.getArgumentTypes(method.desc).sumOf { it.size }
                                if (method.maxLocals > highest) highest = method.maxLocals
                                for (node in method.instructions.toArray()) {
                                    when (node) {
                                        is VarInsnNode -> {
                                            val end = node.`var` + if (node.opcode == Opcodes.LLOAD || node.opcode == Opcodes.DLOAD || node.opcode == Opcodes.LSTORE || node.opcode == Opcodes.DSTORE) 2 else 1
                                            if (end > highest) highest = end
                                        }
                                        is IincInsnNode -> if (node.`var` + 1 > highest) highest = node.`var` + 1
                                    }
                                }
                                tempBaseLocal = highest
                            }
                            val slots = IntArray(argTypes.size)
                            var slotCursor = tempBaseLocal
                            for (i in argTypes.indices) {
                                slots[i] = slotCursor
                                slotCursor += argTypes[i].size
                            }
                            if (slotCursor > method.maxLocals) method.maxLocals = slotCursor
                            val lowered = InsnList()
                            for (i in argTypes.indices.reversed()) {
                                lowered.add(VarInsnNode(argTypes[i].getOpcode(Opcodes.ISTORE), slots[i]))
                            }
                            lowered.add(TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"))
                            lowered.add(InsnNode(Opcodes.DUP))
                            lowered.add(MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false))
                            val literalBuf = StringBuilder()
                            var argIdx = 0
                            var constIdx = 0
                            var partIdx = 0
                            fun flushLiteral() {
                                if (literalBuf.isNotEmpty()) {
                                    lowered.add(encryptedInstructions(literalBuf.toString(), "$location@$instructionIndex#${partIdx++}", records))
                                    lowered.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false))
                                    literalBuf.setLength(0)
                                }
                            }
                            for (ch in recipe) {
                                when (ch) {
                                    '\u0001' -> {
                                        flushLiteral()
                                        val argType = argTypes[argIdx]
                                        lowered.add(VarInsnNode(argType.getOpcode(Opcodes.ILOAD), slots[argIdx]))
                                        val appendDesc = when (argType.sort) {
                                            Type.BOOLEAN -> "(Z)Ljava/lang/StringBuilder;"
                                            Type.CHAR -> "(C)Ljava/lang/StringBuilder;"
                                            Type.BYTE, Type.SHORT, Type.INT -> "(I)Ljava/lang/StringBuilder;"
                                            Type.LONG -> "(J)Ljava/lang/StringBuilder;"
                                            Type.FLOAT -> "(F)Ljava/lang/StringBuilder;"
                                            Type.DOUBLE -> "(D)Ljava/lang/StringBuilder;"
                                            Type.OBJECT -> if (argType.descriptor == "Ljava/lang/String;") "(Ljava/lang/String;)Ljava/lang/StringBuilder;" else "(Ljava/lang/Object;)Ljava/lang/StringBuilder;"
                                            else -> "(Ljava/lang/Object;)Ljava/lang/StringBuilder;"
                                        }
                                        lowered.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", appendDesc, false))
                                        argIdx++
                                    }
                                    '\u0002' -> {
                                        flushLiteral()
                                        val constant = extraConstants[constIdx++].toString()
                                        lowered.add(encryptedInstructions(constant, "$location@$instructionIndex#${partIdx++}", records))
                                        lowered.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false))
                                    }
                                    else -> literalBuf.append(ch)
                                }
                            }
                            flushLiteral()
                            lowered.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false))
                            method.instructions.insertBefore(instruction, lowered)
                            method.instructions.remove(instruction)
                        }
                    } else if (instruction is MethodInsnNode && "${instruction.owner}.${instruction.name}${instruction.desc}" in removeLogCalls) {
                        val result = Type.getReturnType(instruction.desc)
                        var following = instruction.next
                        while (following is org.objectweb.asm.tree.LineNumberNode || following is org.objectweb.asm.tree.FrameNode) following = following.next
                        val discard = when (result.size) { 1 -> Opcodes.POP; 2 -> Opcodes.POP2; else -> -1 }
                        if (result.sort == Type.VOID || following?.opcode == discard) {
                            val pops = InsnList()
                            Type.getArgumentTypes(instruction.desc).reversed().forEach {
                                pops.add(InsnNode(if (it.size == 2) Opcodes.POP2 else Opcodes.POP))
                            }
                            if (instruction.opcode != Opcodes.INVOKESTATIC) pops.add(InsnNode(Opcodes.POP))
                            method.instructions.insertBefore(instruction, pops)
                            if (result.sort != Type.VOID) method.instructions.remove(following)
                            method.instructions.remove(instruction)
                            records += mapOf("location" to "$location@$instructionIndex", "status" to "LOG_REMOVED", "signature" to "${instruction.owner}.${instruction.name}${instruction.desc}")
                        } else records += mapOf("location" to "$location@$instructionIndex", "status" to "PRESERVED", "reason" to "LOG_RETURN_VALUE_USED")
                    }
                    instructionIndex++
                }
            }
            val lifecycleArg = if (lifecycleGuardEnabled &&
                (access and Opcodes.ACC_INTERFACE) == 0 &&
                (method.access and (Opcodes.ACC_STATIC or Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE or Opcodes.ACC_SYNTHETIC or Opcodes.ACC_BRIDGE)) == 0 &&
                method.instructions.size() > 0) {
                when ("${method.name}${method.desc}") {
                    "onCreate()V",
                    "onCreate(Landroid/os/Bundle;)V",
                    "onCreate(Landroid/os/Bundle;Landroid/os/PersistableBundle;)V",
                    "onResume()V",
                    "onStartCommand(Landroid/content/Intent;II)I" -> 0
                    "onReceive(Landroid/content/Context;Landroid/content/Intent;)V" -> 1
                    else -> -1
                }
            } else -1
            if (lifecycleArg >= 0) {
                method.instructions.insert(InsnList().apply {
                    add(VarInsnNode(Opcodes.ALOAD, lifecycleArg))
                    add(MethodInsnNode(Opcodes.INVOKESTATIC, "com/appshield/runtime/ShieldStartup", "verifyHost", "(Ljava/lang/Object;)V", false))
                })
                records += mapOf("location" to location, "status" to "LIFECYCLE_GUARDED")
            }
        }
        if (constantInitializers.size() > 0) {
            val initializer = methods.firstOrNull { it.name == "<clinit>" } ?: MethodNode(Opcodes.ACC_STATIC, "<clinit>", "()V", null, null).also {
                it.instructions.add(InsnNode(Opcodes.RETURN)); methods.add(it)
            }
            // JVM initializes ConstantValue fields before any user-written static initializer.
            initializer.instructions.insert(constantInitializers)
        }
        if (records.any { it["status"] == "ENCRYPTED" || it["status"] == "LOG_REMOVED" || it["status"] == "VM_PROTECTED" || it["status"] == "LIFECYCLE_GUARDED" }) {
            visitField(Opcodes.ACC_PUBLIC or Opcodes.ACC_STATIC or Opcodes.ACC_FINAL or Opcodes.ACC_SYNTHETIC,
                "\$appshield\$v1", "I", null, 1).visitEnd()
            for (method in methods) {
                val size = CodeSizeEvaluator(null)
                method.accept(size)
                check(size.maxSize <= 32768) { "TRANSFORM_FAILED: $name#${method.name}${method.desc} exceeds the 32 KiB transformed method budget" }
            }
        }
        recordSink(name, records)
        accept(next)
    }

    private fun encryptedInstructions(value: String, location: String, records: MutableList<Map<String, Any>>): InsnList {
        // Charset encoders replace unpaired surrogates; write Java's original UTF-16 code units directly.
        val plaintext = ByteArray(value.length * 2)
        value.forEachIndexed { index, char -> plaintext[index * 2] = (char.code ushr 8).toByte(); plaintext[index * 2 + 1] = char.code.toByte() }
        val plaintextDigest = sha256(plaintext)
        val recordId = sha256(location.toByteArray(StandardCharsets.UTF_8))
        val protocol = if (legacyAndroid) 2 else 1
        // A module master key remains build-only; each location receives independent material.
        val recordKey = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(key, "HmacSHA256"))
            doFinal("string-key:$taskId:$modulePath:$recordId".toByteArray(StandardCharsets.UTF_8))
        }
        val mask = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(nonceSeed, "HmacSHA256"))
            doFinal("string-mask:$recordId".toByteArray(StandardCharsets.UTF_8))
        }
        val nonce = Mac.getInstance("HmacSHA256").run {
            init(SecretKeySpec(nonceSeed, "HmacSHA256"))
            doFinal("$protocol:$recordId:$plaintextDigest".toByteArray(StandardCharsets.UTF_8)).copyOf(12)
        }
        val nonceHex = nonce.joinToString("") { "%02x".format(it) }
        val nonceIdentity = "$keyHex:$nonceHex"
        val prior = nonceRecords.putIfAbsent(nonceIdentity, "$protocol:$recordId:$plaintextDigest")
        check(prior == null || prior == "$protocol:$recordId:$plaintextDigest") { "TRANSFORM_FAILED: AES-GCM nonce collision at $location" }
        val aad = "$protocol\u0000$taskId\u0000$modulePath\u0000$recordId".toByteArray(StandardCharsets.UTF_8)
        val ciphertext = Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(recordKey, "AES"), GCMParameterSpec(128, nonce))
            if (legacyAndroid) {
                // API 19/20 providers lack JCE AAD support; authenticate context inside the encrypted frame.
                doFinal(ByteBuffer.allocate(4 + aad.size + plaintext.size).putInt(aad.size).put(aad).put(plaintext).array())
            } else {
                updateAAD(aad); doFinal(plaintext)
            }
        }
        val payloadHex = (if (legacyAndroid) "2:" else "") + (nonce + ciphertext).joinToString("") { "%02x".format(it) }
        val aadHex = aad.joinToString("") { "%02x".format(it) }
        val variant = recordId.substring(0, 2).toInt(16) and 3
        records += mapOf("recordId" to recordId, "location" to location, "sha256Utf16Be" to plaintextDigest,
            "status" to "ENCRYPTED", "utf16Length" to value.length, "protocolVersion" to protocol, "decoderVariant" to variant)
        fun InsnList.addPayload() {
            if (payloadHex.length <= 8192) add(LdcInsnNode(payloadHex)) else {
                add(TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder")); add(InsnNode(Opcodes.DUP))
                add(MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false))
                payloadHex.chunked(8192).forEach {
                    add(LdcInsnNode(it)); add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false))
                }
                add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false))
            }
        }
        return InsnList().apply {
            when (variant) {
                0 -> {
                    val share = ByteArray(32) { i -> ((recordKey[i].toInt() xor mask[i].toInt()) and 255).toByte() }
                    for (slot in 0 until 4) add(LdcInsnNode(packLong(share, slot * 8)))
                    for (slot in 0 until 4) add(LdcInsnNode(packLong(mask, slot * 8)))
                    addPayload()
                    add(LdcInsnNode(aadHex))
                    add(MethodInsnNode(Opcodes.INVOKESTATIC, "com/appshield/runtime/ShieldStrings", "decodeLongs",
                        "(JJJJJJJJLjava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false))
                }
                1 -> {
                    val salt = ByteBuffer.wrap(mask, 0, 4).int
                    val right = ByteArray(32)
                    for (i in 0 until 32) {
                        right[31 - i] = ((recordKey[i].toInt() xor mask[i].toInt() xor (salt + i * 31)) and 255).toByte()
                    }
                    addPayload()
                    add(LdcInsnNode(encode64(mask)))
                    add(LdcInsnNode(encode64(right)))
                    add(LdcInsnNode(aadHex))
                    add(LdcInsnNode(salt))
                    add(MethodInsnNode(Opcodes.INVOKESTATIC, "com/appshield/runtime/ShieldStrings", "decodeXor",
                        "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;I)Ljava/lang/String;", false))
                }
                2 -> {
                    val shift = (mask[7].toInt() and 7) + 1
                    val left = ByteArray(32) { i ->
                        val r = (shift + i) and 7
                        val v = recordKey[i].toInt() and 255
                        val rot = ((v ushr r) or (v shl (8 - r))) and 255
                        ((rot + (mask[i].toInt() and 255)) and 255).toByte()
                    }
                    add(LdcInsnNode(shift))
                    add(LdcInsnNode(aadHex))
                    add(LdcInsnNode(encode64(mask)))
                    addPayload()
                    add(LdcInsnNode(encode64(left)))
                    add(MethodInsnNode(Opcodes.INVOKESTATIC, "com/appshield/runtime/ShieldStrings", "decodeSub",
                        "(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", false))
                }
                else -> {
                    val seed = ByteBuffer.wrap(mask, 12, 4).int
                    val packed = ByteArray(32) { i ->
                        ((recordKey[i].toInt() xor mask[i].toInt() xor (seed ushr ((i and 3) * 8))) and 255).toByte()
                    }
                    add(LdcInsnNode(encode64(mask)))
                    add(LdcInsnNode(seed))
                    addPayload()
                    add(LdcInsnNode(aadHex))
                    for (slot in 0 until 4) add(LdcInsnNode(packLong(packed, slot * 8)))
                    add(MethodInsnNode(Opcodes.INVOKESTATIC, "com/appshield/runtime/ShieldStrings", "decodeChunked",
                        "(Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;JJJJ)Ljava/lang/String;", false))
                }
            }
        }
    }

    companion object {
        private const val B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        private val nonceRecords = ConcurrentHashMap<String, String>()

        private fun packLong(bytes: ByteArray, offset: Int): Long {
            var value = 0L
            for (i in 0 until 8) value = (value shl 8) or (bytes[offset + i].toLong() and 255L)
            return value
        }

        private fun encode64(data: ByteArray): String {
            val out = StringBuilder((data.size * 4 + 2) / 3)
            var i = 0
            while (i < data.size) {
                val b0 = data[i].toInt() and 255
                val b1 = if (i + 1 < data.size) data[i + 1].toInt() and 255 else 0
                val b2 = if (i + 2 < data.size) data[i + 2].toInt() and 255 else 0
                out.append(B64[b0 ushr 2])
                out.append(B64[((b0 and 3) shl 4) or (b1 ushr 4)])
                if (i + 1 < data.size) out.append(B64[((b1 and 15) shl 2) or (b2 ushr 6)])
                if (i + 2 < data.size) out.append(B64[b2 and 63])
                i += 3
            }
            return out.toString()
        }

        private fun matchesSelector(selector: String, location: String): Boolean {
            val normalized = selector.replace('.', '/')
            return if (normalized.endsWith("*")) location.startsWith(normalized.dropLast(1)) else location == normalized
        }
    }
}
