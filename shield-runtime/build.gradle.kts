plugins {
    id("com.android.library")
    `maven-publish`
}

group = "com.appshield"
version = "0.1.0"

// Keep Java 8 bytecode consumable by older D8/R8; JDK 21 emits unnamed MethodParameters on enums.
java { toolchain.languageVersion.set(JavaLanguageVersion.of(17)) }

android {
    namespace = "com.appshield.runtime"
    ndkVersion = "25.2.9519653"
    externalNativeBuild { cmake { path = file("../native/method-vm/CMakeLists.txt"); version = "3.22.1" } }
    compileSdk = providers.gradleProperty("appshield.compileSdk").orNull?.toInt() ?: 35
    defaultConfig {
        minSdk = 19
        ndk { abiFilters += listOf("armeabi-v7a", "arm64-v8a", "x86", "x86_64") }
        externalNativeBuild { cmake { arguments += "-DANDROID_STL=c++_static" } }
        consumerProguardFiles("consumer-rules.pro")
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_1_8
        targetCompatibility = JavaVersion.VERSION_1_8
    }
    publishing { singleVariant("release") { withSourcesJar() } }
}

tasks.withType<Test>().configureEach { useJUnitPlatform() }

dependencies {
    testImplementation(platform("org.junit:junit-bom:5.12.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

afterEvaluate {
    publishing {
        publications {
            create<MavenPublication>("release") {
                from(components["release"])
                artifactId = "shield-runtime"
            }
        }
        repositories { maven { name = "localBundle"; url = uri(rootProject.layout.buildDirectory.dir("repo")) } }
    }
}
