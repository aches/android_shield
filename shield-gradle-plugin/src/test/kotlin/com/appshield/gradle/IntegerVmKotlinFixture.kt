package com.appshield.gradle

object IntegerVmKotlinFixture {
    @JvmStatic fun mix(value: Int, rounds: Int): Int {
        var result = value
        var index = 0
        while (index < (rounds and 31)) {
            result = if ((result and 1) == 0) (result ushr 1) xor 0x713429 else result * 31 + index
            index++
        }
        return result
    }
}
