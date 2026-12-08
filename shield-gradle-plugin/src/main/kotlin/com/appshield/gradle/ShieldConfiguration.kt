package com.appshield.gradle

import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.gradle.api.GradleException
import java.io.File
import java.security.MessageDigest
import org.objectweb.asm.Type

internal val shieldJson = GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create()

internal fun sha256(bytes: ByteArray): String = MessageDigest.getInstance("SHA-256")
    .digest(bytes).joinToString("") { "%02x".format(it) }

internal data class ShieldConfiguration(
    val file: File,
    val json: JsonObject,
    val taskId: String,
    val configSha256: String,
    val applicationModule: String,
    val variant: String,
    val ownedModules: Set<String>,
    val includePackages: List<String>,
    val removeLogCalls: Set<String>,
    val preservedSelectors: List<String>,
    val compatibilityFile: File?,
    val compatibilityRules: List<String>,
    val promptInjectionText: String?,
    val methodVmEnabled: Boolean = false,
    val methodVmSelectors: List<String> = listOf("*"),
    val moduleVariants: Map<String, String> = emptyMap(),
) {
    companion object {
        fun read(file: File): ShieldConfiguration {
            try {
                val bytes = file.readBytes()
                val json = JsonParser.parseString(bytes.toString(Charsets.UTF_8)).asJsonObject
                val allowed = setOf("schemaVersion", "taskId", "projectDirectory", "applicationModule", "variant", "moduleVariants", "ownedModules", "toolchainProfile", "sourceSha256", "dependencySha256", "protection", "signing", "validationPlanFile")
                require(json.keySet().all { it in allowed }) { "Unknown snapshot field: ${json.keySet() - allowed}" }
                require(json["schemaVersion"]?.asInt == 1) { "schemaVersion must be 1" }
                val taskId = json["taskId"]?.asString ?: error("taskId is required")
                require(taskId.matches(Regex("[A-Za-z0-9_-]{1,100}"))) { "taskId contains invalid characters" }
                require(File(json["projectDirectory"].asString).isAbsolute) { "projectDirectory must be absolute" }
                val ownedModules = json.getAsJsonArray("ownedModules")?.map { it.asString }?.toSet() ?: setOf(json["applicationModule"].asString)
                val moduleVariants = json.getAsJsonObject("moduleVariants")?.entrySet()?.associate { (module, value) ->
                    require(module in ownedModules && value.isJsonPrimitive && value.asJsonPrimitive.isString &&
                        value.asString.matches(Regex("[A-Za-z_][A-Za-z0-9_]*"))) { "Invalid moduleVariants entry: $module" }
                    module to value.asString
                } ?: emptyMap()
                require(moduleVariants[json["applicationModule"].asString]?.let { it == json["variant"].asString } != false) { "Application module variant must match variant" }
                for (field in listOf("sourceSha256", "dependencySha256")) {
                    json[field]?.let { require(it.asString.matches(Regex("[0-9a-f]{64}"))) { "$field must be a lowercase SHA-256 digest" } }
                }
                val protection = json.getAsJsonObject("protection") ?: JsonObject()
                val protectionFields = setOf("r8", "strings", "includePackages", "compatibilityFile", "requiredStrings", "removeLogCalls", "nativeTargets", "integrity", "promptInjection", "methodVm")
                require(protection.keySet().all { it in protectionFields }) { "Unknown protection field: ${protection.keySet() - protectionFields}" }
                val vm = protection.getAsJsonObject("methodVm")
                require(vm == null || vm.keySet().all { it in setOf("enabled", "selectors") }) { "Unknown methodVm field" }
                val vmEnabled = vm?.get("enabled")?.let {
                    require(it.isJsonPrimitive && it.asJsonPrimitive.isBoolean) { "methodVm.enabled must be boolean" }; it.asBoolean
                } ?: false
                val vmSelectors = vm?.getAsJsonArray("selectors")?.map { it.asString } ?: listOf("*")
                require(vmSelectors.isNotEmpty() && vmSelectors.all { selector ->
                    selector.isNotBlank() && selector.length <= 1024 && !selector.any { it.isWhitespace() } &&
                        '*' !in selector.dropLast(1) && (selector == "*" || selector.substringBefore('#').removeSuffix("*")
                        .matches(Regex("[A-Za-z_$][A-Za-z0-9_$. /]*".replace(" ", ""))))
                }) { "Invalid methodVm selectors; use class, class-prefix*, or class#method(JVM descriptor)" }
                val promptInjection = protection.getAsJsonObject("promptInjection")
                var promptInjectionText: String? = null
                if (promptInjection != null) {
                    require(promptInjection.keySet().all { it in setOf("enabled", "text") }) { "Unknown promptInjection field" }
                    val enabled = promptInjection["enabled"]
                    require(enabled?.isJsonPrimitive == true && enabled.asJsonPrimitive.isBoolean) { "promptInjection.enabled must be a boolean" }
                    val text = promptInjection["text"]
                    require(text == null || (text.isJsonPrimitive && text.asJsonPrimitive.isString)) { "promptInjection.text must be a string" }
                    if (enabled.asBoolean) {
                        promptInjectionText = text?.asString
                        require(!promptInjectionText.isNullOrBlank() && promptInjectionText.toByteArray(Charsets.UTF_8).size <= 8192) {
                            "promptInjection.text must be nonblank and at most 8192 UTF-8 bytes"
                        }
                    }
                }
                val includePackages = protection.getAsJsonArray("includePackages")?.map { it.asString } ?: emptyList()
                require(includePackages.all { it.matches(Regex("[A-Za-z_$][A-Za-z0-9_$]*(\\.[A-Za-z_$][A-Za-z0-9_$]*)*")) }) { "Invalid includePackages prefix" }
                val compatibility = protection["compatibilityFile"]?.takeUnless { it.isJsonNull }?.asString
                    ?.let { File(json["projectDirectory"].asString, it) }
                val preserved = mutableListOf<String>()
                val rules = mutableListOf<String>()
                if (compatibility != null) {
                    require(compatibility.isFile) { "compatibilityFile does not exist: $compatibility" }
                    val root = JsonParser.parseString(compatibility.readText())
                    if (root.isJsonObject) require(root.asJsonObject["schemaVersion"]?.asInt == 1) { "Compatibility schemaVersion must be 1" }
                    val entries = if (root.isJsonArray) root.asJsonArray else root.asJsonObject.getAsJsonArray("entries")
                    for (entry in entries ?: error("compatibility entries are required")) {
                        val value = entry.asJsonObject
                        require(value.keySet().all { it in setOf("selector", "action", "reason", "testCaseIds") }) { "Unknown compatibility entry field" }
                        val selector = value["selector"].asString
                        require(!value["reason"].asString.isBlank()) { "Compatibility rules require a reason" }
                        when (value["action"].asString) {
                            "PRESERVE_STRING" -> preserved += selector
                            "PRESERVE_LOG_RETURN" -> Unit // Used return values are preserved by the transform unconditionally.
                            "KEEP_NAME", "KEEP_MEMBER" -> {
                                val className = selector.substringBefore('#').replace('/', '.')
                                require(className.matches(Regex("[A-Za-z_$][A-Za-z0-9_$.*]*"))) { "Invalid keep class selector: $selector" }
                                if ('#' !in selector) rules += "-keep,allowoptimization class $className { public <init>(); }"
                                else {
                                    val member = selector.substringAfter('#')
                                    val specification = when {
                                        '(' in member -> {
                                            val descriptor = member.substring(member.indexOf('('))
                                            val method = member.substringBefore('(')
                                            val arguments = Type.getArgumentTypes(descriptor).joinToString(",") { it.className }
                                            if (method == "<init>") "<init>($arguments)" else "${Type.getReturnType(descriptor).className} $method($arguments)"
                                        }
                                        ':' in member -> "${Type.getType(member.substringAfter(':')).className} ${member.substringBefore(':')}"
                                        else -> error("Member selectors must include a JVM descriptor: $selector")
                                    }
                                    rules += "-keep,allowoptimization class $className { $specification; }"
                                }
                            }
                            else -> error("Unknown compatibility action: ${value["action"]}")
                        }
                    }
                }
                val defaultDebugLogs = setOf(
                    "android/util/Log.v(Ljava/lang/String;Ljava/lang/String;)I",
                    "android/util/Log.v(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I",
                    "android/util/Log.d(Ljava/lang/String;Ljava/lang/String;)I",
                    "android/util/Log.d(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I",
                )
                return ShieldConfiguration(file.absoluteFile, json, taskId, sha256(bytes), json["applicationModule"].asString,
                    json["variant"].asString, ownedModules,
                    includePackages, protection.getAsJsonArray("removeLogCalls")?.map { it.asString }?.toSet() ?: defaultDebugLogs, preserved, compatibility, rules, promptInjectionText, vmEnabled, vmSelectors, moduleVariants)
            } catch (exception: Exception) {
                throw GradleException("CONFIG_INVALID: ${file.absolutePath}: ${exception.message}", exception)
            }
        }
    }
}
