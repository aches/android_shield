import java.io.File

plugins {
    kotlin("jvm") version "1.9.22"
    `java-gradle-plugin`
    `maven-publish`
}

group = "com.appshield"
version = "0.1.0"
kotlin {
    jvmToolchain(17)
}
tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    kotlinOptions {
        jvmTarget = "11"
        languageVersion = "1.6"
        apiVersion = "1.6"
    }
}
java { sourceCompatibility = JavaVersion.VERSION_11; targetCompatibility = JavaVersion.VERSION_11 }
dependencyLocking { lockAllConfigurations() }
val androidPluginsUnderTest = listOf("7.3.1", "8.2.1", "8.11.1").associateWith { version ->
    configurations.create("androidPluginUnderTest" + version.replace(".", "_"))
}

dependencies {
    compileOnly("com.android.tools.build:gradle-api:7.3.1")
    implementation("com.google.code.gson:gson:2.11.0")
    implementation("org.ow2.asm:asm:9.7.1")
    implementation("org.ow2.asm:asm-tree:9.7.1")
    implementation("org.ow2.asm:asm-commons:9.7.1")
    implementation("org.ow2.asm:asm-util:9.7.1")
    implementation("org.ow2.asm:asm-analysis:9.7.1")
    testImplementation(gradleTestKit())
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
    testImplementation("com.android.tools.build:gradle-api:7.3.1")
    androidPluginsUnderTest.forEach { (version, configuration) -> add(configuration.name, "com.android.tools.build:gradle:$version") }
}

gradlePlugin {
    plugins {
        create("appShield") {
            id = "com.appshield.android"
            implementationClass = "com.appshield.gradle.AppShieldPlugin"
            displayName = "AppShield Android protection"
            description = "Builds the original Android variant with local protection and an unsigned APK index."
        }
    }
}

// Nested sample builds may recompile this included plugin while TestKit is running.
// Keep the test JVM and provider on an immutable copy of the tested JAR.
val frozenTestPlugin = layout.buildDirectory.file("test-plugin/shield-gradle-plugin-${project.version}.jar")
val freezeTestPlugin by tasks.registering(Copy::class) {
    dependsOn(tasks.jar)
    from(tasks.jar)
    into(layout.buildDirectory.dir("test-plugin"))
}
tasks.named<org.gradle.plugin.devel.tasks.PluginUnderTestMetadata>("pluginUnderTestMetadata") {
    dependsOn(freezeTestPlugin)
    pluginClasspath.setFrom(frozenTestPlugin, configurations.runtimeClasspath.map { configuration ->
        configuration.incoming.artifactView {
            componentFilter { it is org.gradle.api.artifacts.component.ModuleComponentIdentifier }
        }.files
    })
}

val methodVmHostDirectory = rootProject.layout.projectDirectory.dir("../native/build/method-vm-host")
val buildMethodVmHost by tasks.registering(Exec::class) {
    inputs.files(rootProject.file("../native/src/method_vm.cpp"), rootProject.file("../native/src/method_vm_jni.cpp"),
        rootProject.file("../native/include/appshield/method_vm.hpp"), rootProject.file("../native/tests/build_method_vm_host.py"))
    val testLauncher = javaToolchains.launcherFor { languageVersion.set(JavaLanguageVersion.of(17)) }
    inputs.property("testJdk", testLauncher.map { it.metadata.installationPath.asFile.absolutePath })
    outputs.dir(methodVmHostDirectory)
    doFirst {
        commandLine("python3", rootProject.file("../native/tests/build_method_vm_host.py").absolutePath,
            "--java-home", testLauncher.get().metadata.installationPath.asFile.absolutePath,
            "--output-dir", methodVmHostDirectory.asFile.absolutePath)
    }
}

tasks.test {
    dependsOn(buildMethodVmHost, freezeTestPlugin)
    classpath = classpath.minus(sourceSets.main.get().output).plus(files(frozenTestPlugin))
    systemProperty("java.library.path", methodVmHostDirectory.asFile.absolutePath)
    useJUnitPlatform()
    testLogging.exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    systemProperty("appshield.root", rootProject.projectDir.parentFile.absolutePath)
    inputs.property("androidFunctionalTestsEnabled", providers.environmentVariable("APPSHIELD_ANDROID_TESTS").getOrElse("false"))
    inputs.property("androidMatrix", androidPluginsUnderTest.keys.joinToString(","))
    inputs.dir(rootProject.file("../shield-runtime/src/main/java"))
    doFirst {
        if (providers.environmentVariable("APPSHIELD_ANDROID_TESTS").orNull == "true") {
            androidPluginsUnderTest.forEach { (version, configuration) ->
                systemProperty("appshield.test.agp.$version", configuration.files.joinToString(File.pathSeparator) { it.absolutePath })
            }
        }
    }
}
publishing { repositories { maven { name = "localBundle"; url = uri("../build/repo") } } }

// The desktop init script loads these locally beside the selected build's own AGP.
tasks.register<Sync>("bundleAutoIntegrationClasspath") {
    dependsOn(tasks.jar)
    from(tasks.jar)
    from(configurations.runtimeClasspath.map { configuration ->
        configuration.incoming.artifactView {
            componentFilter { it is org.gradle.api.artifacts.component.ModuleComponentIdentifier }
        }.files
    })
    into(layout.projectDirectory.dir("../build/auto-integration/plugin"))
}
