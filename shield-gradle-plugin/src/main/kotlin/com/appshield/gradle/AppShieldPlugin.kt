package com.appshield.gradle

import com.android.build.api.artifact.SingleArtifact
import com.android.build.api.dsl.ApplicationExtension
import com.android.build.api.dsl.LibraryExtension
import com.android.build.api.instrumentation.FramesComputationMode
import com.android.build.api.instrumentation.InstrumentationScope
import com.android.build.api.variant.ApplicationAndroidComponentsExtension
import com.android.build.api.variant.LibraryAndroidComponentsExtension
import com.android.build.api.variant.Variant
import org.gradle.api.GradleException
import org.gradle.api.Plugin
import org.gradle.api.Project
import org.gradle.api.file.RegularFileProperty
import org.gradle.api.provider.SetProperty
import java.io.File
import java.util.Locale

abstract class AppShieldExtension {
    abstract val enabledVariants: SetProperty<String>
    abstract val configFile: RegularFileProperty
}

class AppShieldPlugin : Plugin<Project> {
    override fun apply(project: Project) {
        val extension = project.extensions.create("appShield", AppShieldExtension::class.java)
        extension.enabledVariants.convention(emptySet())
        val taskFile = project.providers.gradleProperty("appshield.taskFile").orNull?.let { File(it).absoluteFile }
        var config: ShieldConfiguration? = null
        val variantProfiles = mutableListOf<Map<String, Any?>>()
        val describe = project.tasks.register("appShieldDescribe", DescribeShieldTask::class.java) {
            it.group = "appshield"
            it.description = "Describe Android modules and variants using the public Android Components API"
            it.outputFile.set(project.providers.gradleProperty("appshield.describeFile").map { path -> project.layout.file(project.provider { File(path) }).get() }
                .orElse(project.layout.buildDirectory.file("appshield/project-profile.json")))
        }
        project.plugins.withId("com.android.application") {
            val android = project.extensions.getByType(ApplicationExtension::class.java)
            val components = project.extensions.getByType(ApplicationAndroidComponentsExtension::class.java)
            require(components.pluginVersion.major in 7..8 && (components.pluginVersion.major != 7 || components.pluginVersion.minor >= 3)) {
                "TOOLCHAIN_UNSUPPORTED: 当前加固接口适配 AGP 7.3–8.x，实际为 ${components.pluginVersion}；工程版本保持不变"
            }
            components.finalizeDsl {
                val file = taskFile ?: extension.configFile.orNull?.asFile
                config = file?.let(ShieldConfiguration::read)
                config?.takeIf { project.path in it.ownedModules }?.let { active ->
                    require(extension.enabledVariants.get().isEmpty() || active.variant in extension.enabledVariants.get()) {
                        "CONFIG_INVALID: variant ${active.variant} is excluded by appShield.enabledVariants"
                    }
                    project.layout.buildDirectory.set(File(active.file.parentFile, "work/${project.path.trim(':').replace(':', '/') .ifEmpty { "root" }}"))
                    if (it.externalNativeBuild.cmake.path != null) it.externalNativeBuild.cmake.buildStagingDirectory = File(active.file.parentFile, "work/native/${project.path.trim(':').replace(':', '/').ifEmpty { "root" }}/cmake")
                    if (it.externalNativeBuild.ndkBuild.path != null) it.externalNativeBuild.ndkBuild.buildStagingDirectory = File(active.file.parentFile, "work/native/${project.path.trim(':').replace(':', '/').ifEmpty { "root" }}/ndk-build")
                    // Variant names can contain flavors. Resolve the original build type by suffix.
                    val selected = it.buildTypes.filter { type -> active.variant.endsWith(type.name.replaceFirstChar { c -> c.titlecase(Locale.ROOT) }) || active.variant == type.name }
                        .maxByOrNull { type -> type.name.length }
                        ?: throw GradleException("CONFIG_INVALID: no build type matches ${active.variant}")
                    require(!selected.isDebuggable) { "CONFIG_INVALID: AppShield requires a non-debuggable variant" }
                    if (!active.methodVmEnabled) {
                        // AGP 8 changed the getter's JVM return descriptor; resolve this DSL boundary at runtime.
                        val packaging = it.javaClass.methods.first { method -> method.name == "getPackagingOptions" && method.parameterCount == 0 }.invoke(it)
                        val jni = packaging.javaClass.getMethod("getJniLibs").invoke(packaging)
                        @Suppress("UNCHECKED_CAST")
                        val excludes = jni.javaClass.getMethod("getExcludes").invoke(jni) as MutableSet<String>
                        excludes.add("**/libappshield_vm.so")
                    }
                    selected.isMinifyEnabled = true
                    selected.isShrinkResources = true
                    selected.signingConfig = null
                    it.defaultConfig.signingConfig = null
                    it.productFlavors.forEach { flavor -> flavor.signingConfig = null }
                    selected.proguardFiles(android.getDefaultProguardFile("proguard-android-optimize.txt"))
                    val rules = File(project.layout.buildDirectory.get().asFile, "appshield/${active.variant}/rules.pro")
                    selected.proguardFiles(rules)
                }
            }
            components.onVariants { variant ->
                variantProfiles += mapOf("name" to variant.name, "buildType" to variant.buildType,
                    "flavors" to variant.productFlavors.map { mapOf("dimension" to it.first, "name" to it.second) },
                    "applicationId" to variant.applicationId.get(), "minSdk" to variant.minSdkVersion.apiLevel,
                    "debuggable" to (variant.buildType?.let { android.buildTypes.findByName(it)?.isDebuggable } ?: false), "abiFilters" to android.defaultConfig.ndk.abiFilters.toList(),
                    "signingConfigured" to (android.defaultConfig.signingConfig != null ||
                        variant.buildType?.let { type -> android.buildTypes.findByName(type)?.signingConfig } != null ||
                        variant.productFlavors.any { (_, name) -> android.productFlavors.findByName(name)?.signingConfig != null }))
                val active = config?.takeIf { project.path in it.ownedModules && it.variant == variant.name }
                if (active != null) {
                    // Disable V1/V2/V3/V4 at the final variant boundary as well as clearing DSL inheritance.
                    variant.signingConfig.apply {
                        enableV1Signing.set(false); enableV2Signing.set(false)
                        enableV3Signing.set(false); enableV4Signing.set(false)
                    }
                    val prepare = registerProtection(project, variant, active, variant.applicationId.get(), requireNotNull(variant.outputs.first().versionCode.get()) { "CONFIG_INVALID: versionCode is required" }, true)
                    val cap = variant.name.replaceFirstChar { it.titlecase(Locale.ROOT) }
                    project.tasks.register("appShieldBuild$cap", IndexShieldBuildTask::class.java) { task ->
                        task.group = "appshield"
                        task.description = "Build protected unsigned ${variant.name} APKs and bind their mapping and hashes"
                        task.snapshotFile.set(active.file)
                        task.applicationId.set(variant.applicationId)
                        task.variantName.set(variant.name)
                        task.minSdk.set(variant.minSdkVersion.apiLevel)
                        task.toolchainJson.set(shieldJson.toJson(toolchainProfile(project) + ("ndk" to android.ndkVersion)))
                        task.apkDirectory.set(variant.artifacts.get(SingleArtifact.APK))
                        task.mappingFile.set(variant.artifacts.get(SingleArtifact.OBFUSCATION_MAPPING_FILE))
                        task.builtArtifactsLoader.set(variant.artifacts.getBuiltArtifactsLoader())
                        task.transformationsDirectories.from(active.ownedModules.map { module ->
                            File(active.file.parentFile, "work/${module.trim(':').replace(':', '/').ifEmpty { "root" }}/appshield/${active.moduleVariants[module] ?: active.variant}/transformations")
                        })
                        task.nativeEvidenceDirectories.from(active.ownedModules.map { module ->
                            File(active.file.parentFile, "work/native/${module.trim(':').replace(':', '/').ifEmpty { "root" }}")
                        })
                        task.outputFile.set(File(active.file.parentFile, "build-index.json"))
                        task.transformationManifest.set(File(active.file.parentFile, "diagnostics/transformation-manifest.json"))
                        task.diagnosticMapping.set(File(active.file.parentFile, "diagnostics/mapping.txt"))
                        task.dependsOn(prepare)
                    }
                }
            }
            project.afterEvaluate {
                describe.configure { task ->
                    task.profileJson.set(shieldJson.toJson(mapOf("schemaVersion" to 1,
                        "projectDirectory" to project.rootDir.absolutePath, "toolchain" to toolchainProfile(project),
                        "modules" to listOf(mapOf("path" to project.path, "type" to "APPLICATION", "compileSdk" to android.compileSdk,
                            "namespace" to android.namespace, "variants" to variantProfiles)))))
                }
            }
        }
        project.plugins.withId("com.android.library") {
            val android = project.extensions.getByType(LibraryExtension::class.java)
            val components = project.extensions.getByType(LibraryAndroidComponentsExtension::class.java)
            require(components.pluginVersion.major in 7..8 && (components.pluginVersion.major != 7 || components.pluginVersion.minor >= 3)) {
                "TOOLCHAIN_UNSUPPORTED: 当前加固接口适配 AGP 7.3–8.x，实际为 ${components.pluginVersion}；工程版本保持不变"
            }
            components.finalizeDsl {
                config = (taskFile ?: extension.configFile.orNull?.asFile)?.let(ShieldConfiguration::read)
                config?.takeIf { project.path in it.ownedModules }?.let { active ->
                    project.layout.buildDirectory.set(File(active.file.parentFile, "work/${project.path.trim(':').replace(':', '/')}"))
                    if (it.externalNativeBuild.cmake.path != null) it.externalNativeBuild.cmake.buildStagingDirectory = File(active.file.parentFile, "work/native/${project.path.trim(':').replace(':', '/').ifEmpty { "root" }}/cmake")
                    if (it.externalNativeBuild.ndkBuild.path != null) it.externalNativeBuild.ndkBuild.buildStagingDirectory = File(active.file.parentFile, "work/native/${project.path.trim(':').replace(':', '/').ifEmpty { "root" }}/ndk-build")
                }
            }
            components.onVariants { variant ->
                variantProfiles += mapOf("name" to variant.name, "buildType" to variant.buildType, "minSdk" to variant.minSdkVersion.apiLevel)
                config?.takeIf { project.path in it.ownedModules && (it.moduleVariants[project.path] ?: it.variant) == variant.name }?.let { active ->
                    registerProtection(project, variant, active, "", 0, false)
                }
            }
            project.afterEvaluate {
                describe.configure { task -> task.profileJson.set(shieldJson.toJson(mapOf("schemaVersion" to 1,
                    "projectDirectory" to project.rootDir.absolutePath, "toolchain" to toolchainProfile(project),
                    "modules" to listOf(mapOf("path" to project.path, "type" to "LIBRARY", "namespace" to android.namespace,
                        "compileSdk" to android.compileSdk, "variants" to variantProfiles))))) }
            }
        }
    }

    private fun toolchainProfile(project: Project): Map<String, Any> {
        val kotlinModules = project.rootProject.allprojects.mapNotNull { module ->
            module.plugins.findPlugin("org.jetbrains.kotlin.android")?.let { plugin ->
                module.path to plugin.javaClass.getMethod("getPluginVersion").invoke(plugin).toString()
            }
        }.toMap()
        val agp = project.extensions.findByType(ApplicationAndroidComponentsExtension::class.java)?.pluginVersion
            ?: project.extensions.getByType(LibraryAndroidComponentsExtension::class.java).pluginVersion
        val agpVersion = "${agp.major}.${agp.minor}.${agp.micro}" + (agp.previewType?.let { "-$it${if (agp.preview > 0) agp.preview.toString() else ""}" } ?: "")
        return mapOf("gradle" to project.gradle.gradleVersion, "agp" to agpVersion,
            "kotlin" to kotlinModules.values.distinct().joinToString(",").ifEmpty { "not-applied" },
            "kotlinModules" to kotlinModules, "gradleEmbeddedKotlin" to KotlinVersion.CURRENT.toString(),
            "shieldPlugin" to "0.1.0", "jdk" to System.getProperty("java.version"),
            "r8" to Class.forName("com.android.tools.r8.Version").getMethod("getVersionString").invoke(null).toString())
    }

    private fun registerProtection(project: Project, variant: Variant, config: ShieldConfiguration,
        applicationId: String, versionCode: Int, application: Boolean): org.gradle.api.tasks.TaskProvider<PrepareShieldTask> {
        val cap = variant.name.replaceFirstChar { it.titlecase(Locale.ROOT) }
        val prepare = project.tasks.register("appShieldPrepare$cap", PrepareShieldTask::class.java) { task ->
            task.group = "appshield"
            task.snapshotFile.set(config.file)
            config.compatibilityFile?.let { task.compatibilityInputs.from(it) }
            task.modulePath.set(project.path)
            task.applicationId.set(applicationId)
            task.versionCode.set(versionCode)
            task.application.set(application)
            task.materialFile.set(File(config.file.parentFile, "rebuild/${project.path.trim(':').replace(':', '/')}/materials.json"))
            task.rulesFile.set(project.layout.buildDirectory.file("appshield/${variant.name}/rules.pro"))
            task.sourcesDirectory.set(project.layout.buildDirectory.dir("generated/appshield/${variant.name}/java"))
            task.assetsDirectory.set(project.layout.buildDirectory.dir("generated/appshield/${variant.name}/assets"))
        }
        if (application) {
            val startup = project.tasks.register("appShieldStartupManifest$cap", StartupManifestTask::class.java) { task ->
                task.sourcesDirectory.set(project.layout.buildDirectory.dir("generated/appshield/${variant.name}/startup"))
            }
            variant.sources.java?.addGeneratedSourceDirectory(startup, StartupManifestTask::sourcesDirectory)
            variant.artifacts.use(startup).wiredWithFiles(StartupManifestTask::inputManifest, StartupManifestTask::outputManifest)
                .toTransform(SingleArtifact.MERGED_MANIFEST)
        }
        variant.sources.java?.addGeneratedSourceDirectory(prepare, PrepareShieldTask::sourcesDirectory)
        variant.sources.assets?.addGeneratedSourceDirectory(prepare, PrepareShieldTask::assetsDirectory)
        val manifests = File(project.layout.buildDirectory.get().asFile, "appshield/${variant.name}/transformations")
        manifests.mkdirs()
        variant.instrumentation.transformClassesWith(ShieldClassVisitorFactory::class.java, InstrumentationScope.PROJECT) { parameters ->
            parameters.materialFile.set(prepare.flatMap { it.materialFile })
            parameters.includePackages.set(config.includePackages)
            parameters.stringsEnabled.set(config.json.getAsJsonObject("protection")?.get("strings")?.asBoolean ?: true)
            parameters.preserveKotlinConstants.set(!application)
            parameters.minSdk.set(variant.minSdkVersion.apiLevel)
            parameters.methodVmEnabled.set(config.methodVmEnabled)
            parameters.methodVmSelectors.set(config.methodVmSelectors)
            parameters.preservedSelectors.set(config.preservedSelectors)
            parameters.removeLogCalls.set(config.removeLogCalls.toList())
            parameters.taskId.set(config.taskId)
            parameters.modulePath.set(project.path)
            parameters.manifestDirectory.set(manifests.absolutePath)
        }
        variant.instrumentation.setAsmFramesComputationMode(FramesComputationMode.COMPUTE_FRAMES_FOR_INSTRUMENTED_METHODS)
        return prepare
    }
}
