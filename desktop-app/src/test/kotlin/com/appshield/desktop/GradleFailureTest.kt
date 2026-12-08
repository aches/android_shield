package com.appshield.desktop

import org.junit.jupiter.api.Assertions.*
import org.junit.jupiter.api.Test

class GradleFailureTest {
    @Test fun `native compiler error replaces the generic wrapper connection message`() {
        val result = gradleFailureMessage(IllegalStateException("Could not execute build using connection to https://services.gradle.org/distributions/gradle-7.4-bin.zip"), listOf(
            "C/C++: clang++: error: no such file or directory: 'Support/AppShield/jobs/123/source/='",
            "C/C++: clang++: error: invalid argument '/Users/demo/Library/Application' to -fmacro-prefix-map=",
            "* What went wrong:", "Execution failed for task ':app:buildCMakeRelWithDebInfo[arm64-v8a]'.", "* Try:",
        ))
        assertTrue(result.contains("-fmacro-prefix-map"))
        assertTrue(result.contains("buildCMake"))
        assertFalse(result.contains("connection"))
    }

    @Test fun `dependency and network failures retain their specific cause`() {
        val result = gradleFailureMessage(IllegalStateException("Could not execute build"), listOf(
            "* What went wrong:", "> Could not resolve com.example:library:1.0", "> Could not GET 'https://example.com/library.pom'", "> Read timed out", "* Try:",
        ))
        assertTrue(result.contains("Read timed out"))
        assertTrue(result.contains("Could not resolve"))
        assertEquals("example.invalid", gradleFailureMessage(IllegalStateException("Could not execute build", java.net.UnknownHostException("example.invalid")), emptyList()))
    }
}
