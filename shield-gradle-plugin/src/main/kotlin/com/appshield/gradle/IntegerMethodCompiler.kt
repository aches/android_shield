package com.appshield.gradle

import org.objectweb.asm.Opcodes
import org.objectweb.asm.Type
import org.objectweb.asm.tree.*
import org.objectweb.asm.tree.analysis.Analyzer
import org.objectweb.asm.tree.analysis.BasicVerifier
import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Conservative compiler for the bounded int-only protocol documented in INTEGER_VM_V1.md. */
internal object IntegerMethodCompiler {
    data class Result(val programHex: String?, val reason: String?)

    fun compile(owner: String, method: MethodNode, seed: Int): Result {
        if (method.name.startsWith("<")) return Result(null, "CONSTRUCTOR_OR_INITIALIZER")
        if (method.access and (Opcodes.ACC_ABSTRACT or Opcodes.ACC_NATIVE or Opcodes.ACC_SYNCHRONIZED) != 0)
            return Result(null, "UNSUPPORTED_METHOD_FLAGS")
        if (!method.desc.matches(Regex("\\([ZBCSI]*\\)[ZBCSI]"))) return Result(null, "UNSUPPORTED_SIGNATURE")
        if (method.tryCatchBlocks.isNotEmpty()) return Result(null, "EXCEPTION_HANDLER")
        if (method.maxStack !in 1..256 || method.maxLocals !in 0..256) return Result(null, "FRAME_LIMIT")
        val argumentSlots = Type.getArgumentTypes(method.desc).size + if (method.access and Opcodes.ACC_STATIC == 0) 1 else 0
        if (method.maxLocals < argumentSlots) return Result(null, "INVALID_ARGUMENT_SLOTS")
        val instructions = method.instructions.toArray().filter { it.opcode >= 0 && it.opcode != Opcodes.NOP }
        if (instructions.size !in 1..4096) return Result(null, "INSTRUCTION_COUNT_LIMIT")
        val indices = instructions.withIndex().associate { it.value to it.index }
        val words = ArrayList<Int>(instructions.size * 3)
        for (instruction in instructions) {
            var a = 0
            var b = 0
            val code = when (instruction.opcode) {
                in Opcodes.ICONST_M1..Opcodes.ICONST_5 -> { a = instruction.opcode - Opcodes.ICONST_0; 1 }
                Opcodes.BIPUSH, Opcodes.SIPUSH -> { a = (instruction as IntInsnNode).operand; 1 }
                Opcodes.LDC -> {
                    a = (instruction as LdcInsnNode).cst as? Int ?: return Result(null, "NON_INTEGER_CONSTANT")
                    1
                }
                Opcodes.ILOAD, Opcodes.ISTORE -> {
                    a = (instruction as VarInsnNode).`var`
                    if (a !in 0 until method.maxLocals || (a == 0 && method.access and Opcodes.ACC_STATIC == 0))
                        return Result(null, "INVALID_OR_RECEIVER_SLOT")
                    if (instruction.opcode == Opcodes.ILOAD) 2 else 3
                }
                Opcodes.IINC -> {
                    instruction as IincInsnNode
                    a = instruction.`var`; b = instruction.incr
                    if (a !in 0 until method.maxLocals || (a == 0 && method.access and Opcodes.ACC_STATIC == 0))
                        return Result(null, "INVALID_OR_RECEIVER_SLOT")
                    4
                }
                Opcodes.POP -> 5
                Opcodes.DUP -> 6
                Opcodes.IADD -> 10
                Opcodes.ISUB -> 11
                Opcodes.IMUL -> 12
                Opcodes.IDIV -> 13
                Opcodes.IREM -> 14
                Opcodes.INEG -> 15
                Opcodes.ISHL -> 16
                Opcodes.ISHR -> 17
                Opcodes.IUSHR -> 18
                Opcodes.IAND -> 19
                Opcodes.IOR -> 20
                Opcodes.IXOR -> 21
                Opcodes.I2B -> 22
                Opcodes.I2C -> 23
                Opcodes.I2S -> 24
                Opcodes.GOTO -> 30
                in Opcodes.IFEQ..Opcodes.IFLE -> 31 + instruction.opcode - Opcodes.IFEQ
                in Opcodes.IF_ICMPEQ..Opcodes.IF_ICMPLE -> 37 + instruction.opcode - Opcodes.IF_ICMPEQ
                Opcodes.IRETURN -> 50
                else -> return Result(null, "UNSUPPORTED_OPCODE_${instruction.opcode}")
            }
            if (instruction is JumpInsnNode) {
                var target: AbstractInsnNode? = instruction.label
                while (target != null && (target.opcode < 0 || target.opcode == Opcodes.NOP)) target = target.next
                a = indices[target] ?: return Result(null, "INVALID_BRANCH_TARGET")
            }
            words.add(code); words.add(a); words.add(b)
        }
        // Reject invalid frames, incompatible local types and fall-through before emitting a program.
        try { Analyzer(BasicVerifier()).analyze(owner, method) }
        catch (invalid: Exception) { return Result(null, "INVALID_BYTECODE") }
        val bytes = ByteBuffer.allocate((5 + words.size) * 4).order(ByteOrder.LITTLE_ENDIAN)
        bytes.putInt(0x41535631).putInt(method.maxStack).putInt(method.maxLocals).putInt(instructions.size).putInt(seed)
        words.forEachIndexed { index, word ->
            var stream = seed + 0x9e3779b9.toInt() * (index + 1)
            stream = (stream xor (stream ushr 16)) * 0x7feb352d
            stream = (stream xor (stream ushr 15)) * 0x846ca68b.toInt()
            stream = stream xor (stream ushr 16)
            bytes.putInt(word xor stream)
        }
        return Result(bytes.array().joinToString("") { "%02x".format(it) }, null)
    }

    /** Replace the algorithm with argument marshaling, keeping its externally visible JVM signature. */
    fun rewrite(method: MethodNode, programHex: String) {
        val body = InsnList()
        if (programHex.length <= 16000) body.add(LdcInsnNode(programHex)) else {
            body.add(TypeInsnNode(Opcodes.NEW, "java/lang/StringBuilder"))
            body.add(InsnNode(Opcodes.DUP))
            body.add(MethodInsnNode(Opcodes.INVOKESPECIAL, "java/lang/StringBuilder", "<init>", "()V", false))
            programHex.chunked(16000).forEach { chunk ->
                body.add(LdcInsnNode(chunk))
                body.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false))
            }
            body.add(MethodInsnNode(Opcodes.INVOKEVIRTUAL, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false))
        }
        body.add(LdcInsnNode(method.maxLocals))
        body.add(IntInsnNode(Opcodes.NEWARRAY, Opcodes.T_INT))
        val offset = if (method.access and Opcodes.ACC_STATIC == 0) 1 else 0
        for (slot in offset until offset + Type.getArgumentTypes(method.desc).size) {
            body.add(InsnNode(Opcodes.DUP)); body.add(LdcInsnNode(slot))
            body.add(VarInsnNode(Opcodes.ILOAD, slot)); body.add(InsnNode(Opcodes.IASTORE))
        }
        body.add(MethodInsnNode(Opcodes.INVOKESTATIC, "com/appshield/runtime/ShieldVm", "execute", "(Ljava/lang/String;[I)I", false))
        body.add(InsnNode(Opcodes.IRETURN))
        method.instructions = body
        method.tryCatchBlocks.clear()
        method.localVariables?.clear()
        method.visibleLocalVariableAnnotations?.clear()
        method.invisibleLocalVariableAnnotations?.clear()
        method.maxStack = 6
    }
}
