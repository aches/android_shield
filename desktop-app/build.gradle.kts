import org.jetbrains.compose.desktop.application.dsl.TargetFormat

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.compose)
    alias(libs.plugins.compose.compiler)
}

kotlin { jvmToolchain(21) }

dependencies {
    implementation(compose.desktop.currentOs)
    implementation(compose.material3)
    implementation(libs.coroutines.core)
    implementation(libs.coroutines.swing)
    implementation(libs.serialization.json)
    implementation("org.gradle:gradle-tooling-api:8.13")
    runtimeOnly("org.slf4j:slf4j-simple:1.7.36")
    testImplementation(platform(libs.junit.bom))
    testImplementation(libs.junit.jupiter)
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
    testLogging.exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    systemProperty("appshield.root", rootProject.projectDir.absolutePath)
    inputs.property("vmBaseline", providers.environmentVariable("APPSHIELD_VM_BASELINE").orElse(""))
    inputs.property("deviceFixture", providers.environmentVariable("APPSHIELD_DEVICE_FIXTURE").orElse(""))
    inputs.property("runE2E", providers.environmentVariable("APPSHIELD_RUN_E2E").orElse("false"))
    inputs.property("workspaceProject", providers.environmentVariable("APPSHIELD_WORKSPACE_PROJECT").orElse(""))
    inputs.property("workspaceModules", providers.environmentVariable("APPSHIELD_WORKSPACE_MODULES").orElse(""))
    inputs.property("workspaceVariant", providers.environmentVariable("APPSHIELD_WORKSPACE_VARIANT").orElse("release"))
    inputs.property("workspaceGradleHome", providers.environmentVariable("APPSHIELD_WORKSPACE_GRADLE_HOME").orElse(""))
    inputs.property("workspacePackages", providers.environmentVariable("APPSHIELD_WORKSPACE_PACKAGES").orElse(""))
    inputs.property("workspacePromptInjection", providers.environmentVariable("APPSHIELD_WORKSPACE_PROMPT_INJECTION").orElse("true"))
    inputs.property("workspaceEvidence", providers.environmentVariable("APPSHIELD_WORKSPACE_EVIDENCE").orElse(""))
    inputs.property("workspaceBuild", providers.environmentVariable("APPSHIELD_WORKSPACE_BUILD").orElse("false"))
    inputs.property("nativeSmokeSnapshot", providers.environmentVariable("APPSHIELD_NATIVE_SMOKE_SNAPSHOT").orElse(""))
    if (providers.environmentVariable("APPSHIELD_RUN_E2E").orNull == "true" || !providers.environmentVariable("APPSHIELD_WORKSPACE_PROJECT").orNull.isNullOrBlank()) {
        dependsOn("bundleProtectionTools")
        systemProperty("appshield.tools", layout.buildDirectory.dir("bundle-resources/common/AppShieldTools").get().asFile.absolutePath)
        dependsOn(":shield-runtime:publishReleasePublicationToLocalBundleRepository")
        dependsOn(gradle.includedBuild("shield-gradle-plugin").task(":publishAllPublicationsToLocalBundleRepository"))
        inputs.files(listOf("shield-gradle-plugin" to "jar", "shield-runtime" to "aar").flatMap { (artifact, extension) ->
            listOf(extension, "pom", "module").map { suffix -> rootProject.layout.buildDirectory.file("repo/com/appshield/$artifact/0.1.0/$artifact-0.1.0.$suffix") }
        })
    }
}

val bundleProtectionTools by tasks.registering(Sync::class) {
    dependsOn(":shield-runtime:publishReleasePublicationToLocalBundleRepository")
    dependsOn(gradle.includedBuild("shield-gradle-plugin").task(":publishAllPublicationsToLocalBundleRepository"))
    dependsOn(gradle.includedBuild("shield-gradle-plugin").task(":bundleAutoIntegrationClasspath"))
    into(layout.buildDirectory.dir("bundle-resources/common/AppShieldTools"))
    from(rootProject.layout.buildDirectory.dir("repo")) { into("maven") }
    from(rootProject.layout.buildDirectory.dir("auto-integration/plugin")) { into("plugin") }
    from(rootProject.file("native")) { into("native"); exclude("build/**", ".gitignore", "**/__pycache__/**", "**/*.pyc") }
    from(rootProject.file("docs/PROJECT_INTEGRATION.md")) { rename { "README.md" } }
}
tasks.matching { it.name == "prepareAppResources" }.configureEach { dependsOn(bundleProtectionTools) }
// Compose's distributable cache must include nested protection tools, not just desktop classes.
tasks.matching { it.name in setOf("createDistributable", "packageDmg", "packageMsi") }.configureEach {
    dependsOn(bundleProtectionTools)
    inputs.dir(layout.buildDirectory.dir("bundle-resources/common/AppShieldTools"))
        .withPropertyName("bundledProtectionTools")
}


compose.desktop {
    application {
        mainClass = "com.appshield.desktop.MainKt"
        nativeDistributions {
            appResourcesRootDir.set(layout.buildDirectory.dir("bundle-resources"))
            targetFormats(TargetFormat.Dmg, TargetFormat.Msi)
            packageName = "AppShield"
            packageVersion = "0.1.0"
            description = "Android 本地加固工具"
            vendor = "AppShield"
            modules("java.compiler", "java.instrument", "java.management", "java.naming", "java.net.http", "jdk.unsupported", "jdk.crypto.ec")
            windows { menuGroup = "AppShield"; upgradeUuid = "c831ba39-1646-41ef-98ac-b470f0b2be70" }
            macOS { bundleID = "com.appshield.desktop"; packageVersion = "1.0.0" }
        }
    }
}
