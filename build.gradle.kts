plugins {
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.compose) apply false
    alias(libs.plugins.compose.compiler) apply false
    alias(libs.plugins.android.library) apply false
}

allprojects {
    group = "com.appshield"
    version = "0.1.0"
}

tasks.register("verify") {
    group = "verification"
    description = "Build desktop, Android runtime and execute protection tests"
    dependsOn(":desktop-app:test", ":desktop-app:jar", ":shield-runtime:testDebugUnitTest", ":shield-runtime:assembleRelease")
    dependsOn(gradle.includedBuild("shield-gradle-plugin").task(":test"))
}
