package com.appshield.gradle

import com.android.build.api.variant.BuiltArtifactsLoader
import com.google.gson.JsonParser
import org.gradle.api.DefaultTask
import org.gradle.api.GradleException
import org.gradle.api.file.DirectoryProperty
import org.gradle.api.file.ConfigurableFileCollection
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.ListProperty
import org.gradle.api.provider.Property
import org.gradle.api.tasks.Input
import org.gradle.api.tasks.InputDirectory
import org.gradle.api.tasks.InputFile
import org.gradle.api.tasks.InputFiles
import org.gradle.api.tasks.Internal
import org.gradle.api.tasks.Optional
import org.gradle.api.tasks.OutputDirectory
import org.gradle.api.tasks.OutputFile
import org.gradle.api.tasks.PathSensitive
import org.gradle.api.tasks.PathSensitivity
import org.gradle.api.tasks.TaskAction
import org.gradle.work.DisableCachingByDefault
import java.io.File
import java.security.SecureRandom
import java.util.zip.ZipFile

@DisableCachingByDefault(because = "Task-local cryptographic materials must remain on the local machine")
abstract class PrepareShieldTask : DefaultTask() {
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE)
    abstract val snapshotFile: RegularFileProperty
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val compatibilityInputs: ConfigurableFileCollection
    @get:Input abstract val modulePath: Property<String>
    @get:Input abstract val applicationId: Property<String>
    @get:Input abstract val versionCode: Property<Int>
    @get:Input abstract val application: Property<Boolean>
    @get:OutputFile abstract val materialFile: RegularFileProperty
    @get:OutputFile abstract val rulesFile: RegularFileProperty
    @get:OutputDirectory abstract val sourcesDirectory: DirectoryProperty
    @get:OutputDirectory abstract val assetsDirectory: DirectoryProperty

    @TaskAction
    fun prepare() {
        val config = ShieldConfiguration.read(snapshotFile.get().asFile)
        val material = materialFile.get().asFile
        material.parentFile.mkdirs()
        // Reusing a task's material preserves deterministic ciphertext on incremental rebuilds.
        if (!material.exists()) {
            val random = SecureRandom()
            val key = ByteArray(32).also(random::nextBytes)
            val seed = ByteArray(32).also(random::nextBytes)
            material.writeText(shieldJson.toJson(mapOf("schemaVersion" to 1, "taskId" to config.taskId,
                "module" to modulePath.get(), "configSha256" to config.configSha256,
                "keyHex" to key.joinToString("") { "%02x".format(it) },
                "nonceSeedHex" to seed.joinToString("") { "%02x".format(it) })))
            material.setReadable(false, false); material.setWritable(false, false)
            material.setReadable(true, true); material.setWritable(true, true)
        } else {
            val existing = JsonParser.parseString(material.readText()).asJsonObject
            require(existing["configSha256"].asString == config.configSha256 && existing["module"].asString == modulePath.get()) {
                "CONFIG_INVALID: a task directory cannot be reused for a different snapshot or module"
            }
        }
        rulesFile.get().asFile.apply {
            parentFile.mkdirs()
            writeText("""
                # Runtime reflection and Android platform crypto must retain these entry points.
                -keep,allowobfuscation class com.appshield.runtime.ShieldStrings { public static java.lang.String decode*(...); }
                -keep,allowobfuscation class com.appshield.runtime.ShieldStartup { public static void verifyHost(java.lang.Object); }
                -keep class com.appshield.runtime.ShieldStartupProvider { public <init>(); }
                -keep,allowobfuscation class com.appshield.runtime.ShieldIntegrity { public static *** inspect(...); }
                -keep class com.appshield.generated.ShieldIntegrityConfig { public static final java.lang.String JSON; }
                -keepattributes RuntimeVisibleAnnotations,RuntimeInvisibleAnnotations,AnnotationDefault,Signature,InnerClasses,EnclosingMethod
                -keep,allowobfuscation,allowshrinking class com.google.gson.reflect.TypeToken
                -keep,allowobfuscation,allowshrinking class * extends com.google.gson.reflect.TypeToken
                -renamesourcefileattribute SourceFile
                -keepattributes SourceFile,LineNumberTable
            """.trimIndent() + "\n" + config.compatibilityRules.joinToString("\n") + "\n")
            if (application.get() && config.promptInjectionText != null) {
                appendText("-keep class com.appshield.generated.ShieldAnalysisNotice { *; }\n")
            }
        }
        val noticeSource = File(sourcesDirectory.get().asFile, "com/appshield/generated/ShieldAnalysisNotice.java")
        val noticeAsset = File(assetsDirectory.get().asFile, "appshield/ai-analysis-notice.txt")
        sourcesDirectory.get().asFile.mkdirs()
        assetsDirectory.get().asFile.mkdirs()
        // These generated outputs must disappear when the experiment is disabled.
        noticeSource.delete()
        noticeAsset.delete()
        if (application.get() && config.promptInjectionText != null) {
            noticeSource.parentFile.mkdirs()
            noticeSource.writeText("package com.appshield.generated;\npublic final class ShieldAnalysisNotice {\n public static final String TEXT = ${shieldJson.toJson(config.promptInjectionText)};\n private ShieldAnalysisNotice() {}\n}\n")
            noticeAsset.parentFile.mkdirs()
            noticeAsset.writeText(config.promptInjectionText, Charsets.UTF_8)
            logger.lifecycle("AppShield experimental Prompt Injection enabled (effectiveness not evaluated)")
        }
        if (application.get()) {
            val signers = config.json.getAsJsonObject("protection")?.getAsJsonObject("integrity")?.get("expectedSignerSets")
            val policy = shieldJson.toJson(mapOf("schemaVersion" to 1, "taskId" to config.taskId,
                "applicationId" to applicationId.get(), "versionCode" to versionCode.get(),
                "configSha256" to config.configSha256, "expectedSignerSets" to (signers ?: emptyList<Any>())))
            val javaLiteral = shieldJson.toJson(policy)
            File(sourcesDirectory.get().asFile, "com/appshield/generated/ShieldIntegrityConfig.java").apply {
                parentFile.mkdirs()
                writeText("package com.appshield.generated;\npublic final class ShieldIntegrityConfig {\n public static final String JSON = $javaLiteral;\n private ShieldIntegrityConfig() {}\n}\n")
            }
        }
    }
}

@DisableCachingByDefault(because = "Project profiles describe the current local toolchain")
abstract class DescribeShieldTask : DefaultTask() {
    @get:Input abstract val profileJson: Property<String>
    @get:OutputFile abstract val outputFile: RegularFileProperty

    @TaskAction fun describe() {
        outputFile.get().asFile.apply { parentFile.mkdirs(); writeText(profileJson.get()) }
        logger.lifecycle("AppShield profile: ${outputFile.get().asFile}")
    }
}

@DisableCachingByDefault(because = "Build indices bind local APK files and their actual hashes")
abstract class IndexShieldBuildTask : DefaultTask() {
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE)
    abstract val snapshotFile: RegularFileProperty
    @get:InputDirectory @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val apkDirectory: DirectoryProperty
    @get:InputFile @get:PathSensitive(PathSensitivity.NONE)
    abstract val mappingFile: RegularFileProperty
    @get:Internal abstract val builtArtifactsLoader: Property<BuiltArtifactsLoader>
    @get:Input abstract val applicationId: Property<String>
    @get:Input abstract val variantName: Property<String>
    @get:Input abstract val minSdk: Property<Int>
    @get:Input abstract val toolchainJson: Property<String>
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val transformationsDirectories: ConfigurableFileCollection
    @get:InputFiles @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val nativeEvidenceDirectories: ConfigurableFileCollection
    @get:OutputFile abstract val outputFile: RegularFileProperty
    @get:OutputFile abstract val transformationManifest: RegularFileProperty
    @get:OutputFile abstract val diagnosticMapping: RegularFileProperty

    @TaskAction
    fun index() {
        val config = ShieldConfiguration.read(snapshotFile.get().asFile)
        val artifacts = builtArtifactsLoader.get().load(apkDirectory.get())
            ?: throw GradleException("APK_STRUCTURE_INVALID: AGP did not produce APK metadata")
        val outputs = artifacts.elements.mapIndexed { index, artifact ->
            val apk = File(artifact.outputFile)
            ZipFile(apk).use { zip ->
                if (zip.entries().asSequence().any { it.name.matches(Regex("META-INF/[^/]+\\.(RSA|DSA|EC|SF)")) }) {
                    throw GradleException("APK_STRUCTURE_INVALID: expected an unsigned APK: $apk")
                }
            }
            mapOf("artifactId" to "apk-$index", "path" to apk.absolutePath, "sha256" to sha256(apk.readBytes()),
                "minSdk" to minSdk.get(), "versionCode" to artifact.versionCode,
                "independentlyInstallable" to true,
                "filters" to artifact.filters.map { mapOf("filterType" to it.filterType.name, "identifier" to it.identifier) })
        }
        val transformed = transformationsDirectories.files.asSequence().flatMap { it.walkTopDown() }
            .filter { it.isFile && it.extension == "json" }.sortedBy { it.path }
            .map { JsonParser.parseString(it.readText()) }.toList()
        val vmMethods = transformed.flatMap { entry ->
            entry.asJsonObject.getAsJsonArray("records").filter { it.asJsonObject["status"].asString.startsWith("VM_") }
                .map { it.asJsonObject }
        }
        if (config.methodVmEnabled) {
            for (selector in config.methodVmSelectors.filter { '#' in it && !it.endsWith("*") }) {
                require(vmMethods.any { it["location"].asString == selector.replace('.', '/') && it["status"].asString == "VM_PROTECTED" }) {
                    "VM_METHOD_NOT_PROTECTED: $selector was not found or was not protected; verify owned modules and package prefixes"
                }
            }
            require(vmMethods.any { it["status"].asString == "VM_PROTECTED" }) { "VM_NO_METHODS: no eligible methods matched the selected scope" }
        }
        val methodVm = mapOf("enabled" to config.methodVmEnabled,
            "protectedCount" to vmMethods.count { it["status"].asString == "VM_PROTECTED" },
            "eligibleCount" to vmMethods.count { it["status"].asString != "VM_SKIPPED" },
            "skippedCount" to vmMethods.count { it["status"].asString == "VM_SKIPPED" }, "methods" to vmMethods)
        transformationManifest.get().asFile.apply {
            parentFile.mkdirs(); writeText(shieldJson.toJson(mapOf("schemaVersion" to 1, "taskId" to config.taskId,
                "configSha256" to config.configSha256, "classes" to transformed)))
        }
        mappingFile.get().asFile.copyTo(diagnosticMapping.get().asFile.apply { parentFile.mkdirs() }, overwrite = true)
        val nativeSymbols = nativeEvidenceDirectories.files.asSequence().flatMap { it.walkTopDown() }
            .filter { it.isFile && it.name.endsWith(".appshield.json") }.sortedBy { it.path }.map { file ->
                val evidence = JsonParser.parseString(file.readText()).asJsonObject
                require(evidence["schemaVersion"]?.asInt == 1) { "NATIVE_INCOMPATIBLE: unknown native symbol evidence: $file" }
                val binary = File(evidence["binary"].asString)
                require(binary.isFile && sha256(binary.readBytes()) == evidence["binarySha256"].asString) {
                    "NATIVE_INCOMPATIBLE: native binary no longer matches symbol evidence: $binary"
                }
                val symbols = File(evidence["debugFile"].asString)
                val unstripped = File(evidence["unstrippedFile"].asString)
                require(symbols.isFile && sha256(symbols.readBytes()) == evidence["debugSha256"].asString &&
                    unstripped.isFile && sha256(unstripped.readBytes()) == evidence["unstrippedSha256"].asString) {
                    "NATIVE_INCOMPATIBLE: independent symbol files no longer match native evidence: $file"
                }
                val owner = config.ownedModules.firstOrNull { module ->
                    file.toPath().startsWith(File(config.file.parentFile, "work/native/${module.trim(':').replace(':', '/').ifEmpty { "root" }}").toPath())
                } ?: throw GradleException("NATIVE_INCOMPATIBLE: native evidence is outside the owned modules: $file")
                mapOf("module" to owner, "abi" to evidence["abi"].asString, "soPath" to binary.absolutePath,
                    "sha256" to evidence["binarySha256"].asString, "buildId" to evidence["buildId"]?.asString,
                    "symbolFile" to evidence["debugFile"].asString, "symbolSha256" to evidence["debugSha256"].asString,
                    "unstrippedPath" to evidence["unstrippedFile"].asString,
                    "exportRulesSha256" to evidence["exportsSha256"].asString,
                    "evidencePath" to file.absolutePath)
            }.toList()
        val index = mapOf("schemaVersion" to 1, "taskId" to config.taskId, "configSha256" to config.configSha256,
            "applicationId" to applicationId.get(), "variant" to variantName.get(),
            "versionCode" to artifacts.elements.firstOrNull()?.versionCode,
            "sourceSha256" to config.json["sourceSha256"]?.asString,
            "dependencySha256" to config.json["dependencySha256"]?.asString,
            "toolchain" to JsonParser.parseString(toolchainJson.get()), "outputs" to outputs,
            "methodVm" to methodVm,
            "mappingPath" to diagnosticMapping.get().asFile.absolutePath, "nativeSymbols" to nativeSymbols,
            "transformationManifestPath" to transformationManifest.get().asFile.absolutePath,
            "promptInjection" to mapOf("enabled" to (config.promptInjectionText != null),
                "textSha256" to config.promptInjectionText?.let { sha256(it.toByteArray(Charsets.UTF_8)) }))
        outputFile.get().asFile.apply { parentFile.mkdirs(); writeText(shieldJson.toJson(index)) }
        logger.lifecycle("AppShield unsigned build index: ${outputFile.get().asFile}")
    }
}
