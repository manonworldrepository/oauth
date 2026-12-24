pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

rootProject.name = "iam-risk-sdk"

include("iam-risk-core", "iam-risk-spring-boot-starter", "iam-risk-redis", "iam-risk-ai")