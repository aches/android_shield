pluginManagement {
    includeBuild("shield-gradle-plugin")
    repositories {
        System.getenv("APPSHIELD_MAVEN_MIRROR")?.let { configured ->
            val base = if (configured == "true") "https://maven.aliyun.com/repository" else configured
            maven("$base/google")
            maven("$base/public")
            maven("$base/gradle-plugin")
        }
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        System.getenv("APPSHIELD_MAVEN_MIRROR")?.let { configured ->
            val base = if (configured == "true") "https://maven.aliyun.com/repository" else configured
            maven("$base/google")
            maven("$base/public")
        }
        google()
        mavenCentral()
        maven("https://repo.gradle.org/gradle/libs-releases")
    }
}

rootProject.name = "AppShield"
include(":desktop-app", ":shield-runtime")
