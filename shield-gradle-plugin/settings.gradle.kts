pluginManagement {
    repositories {
        if (System.getenv("APPSHIELD_MAVEN_MIRROR") == "true") {
            maven("https://maven.aliyun.com/repository/google")
            maven("https://maven.aliyun.com/repository/public")
            maven("https://maven.aliyun.com/repository/gradle-plugin")
        }
        google(); mavenCentral(); gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        if (System.getenv("APPSHIELD_MAVEN_MIRROR") == "true") {
            maven("https://maven.aliyun.com/repository/google")
            maven("https://maven.aliyun.com/repository/public")
        }
        google(); mavenCentral()
    }
}
rootProject.name = "shield-gradle-plugin"
