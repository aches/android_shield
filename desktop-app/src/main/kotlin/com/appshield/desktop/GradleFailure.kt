package com.appshield.desktop

internal fun gradleFailureMessage(error: Exception, output: List<String>): String {
    val lines = output.map { it.trim().removePrefix("> ").trim() }.filter { it.isNotEmpty() }
    val compiler = lines.firstOrNull { it.contains("error: invalid argument") }
        ?: lines.firstOrNull { it.contains(Regex("(?i)(?:fatal )?error:")) && !it.startsWith("at ") }
    if (compiler != null) {
        val task = lines.firstOrNull { it.startsWith("Execution failed for task ") }
        return listOfNotNull(task, compiler.removePrefix("C/C++: ")).joinToString("\n").take(1600)
    }
    val start = lines.indexOfFirst { it == "* What went wrong:" }
    if (start >= 0) {
        val details = lines.drop(start + 1).takeWhile { !it.startsWith("* ") }.take(8)
        if (details.isNotEmpty()) return details.joinToString("\n").take(1600)
    }
    val cause = generateSequence<Throwable>(error) { it.cause }.lastOrNull { !it.message.isNullOrBlank() }
    return (cause?.message ?: error.message ?: error.javaClass.simpleName).take(1600)
}
