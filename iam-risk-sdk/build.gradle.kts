plugins {
    base
}

group = "com.adapter.ai"
version = providers.gradleProperty("sdkVersion").orElse("0.1.0-SNAPSHOT").get()

subprojects {
    apply(plugin = "java-library")
    apply(plugin = "maven-publish")

    group = rootProject.group
    version = rootProject.version

    repositories {
        mavenCentral()
    }

    extensions.configure<JavaPluginExtension> {
        toolchain.languageVersion.set(JavaLanguageVersion.of(25))
        withSourcesJar()
    }

    dependencies {
        add("testImplementation", platform("org.springframework.boot:spring-boot-dependencies:4.2.1"))
        add("testImplementation", "org.junit.jupiter:junit-jupiter")
        add("testRuntimeOnly", "org.junit.platform:junit-platform-launcher")
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
    }

    extensions.configure<PublishingExtension> {
        repositories {
            maven {
                name = "GitHubPackages"
                url = uri("https://maven.pkg.github.com/manonworldrepository/oauth")
                credentials {
                    username = providers.gradleProperty("gpr.user")
                        .orElse(providers.environmentVariable("GITHUB_ACTOR"))
                        .getOrElse("")
                    password = providers.gradleProperty("gpr.key")
                        .orElse(providers.environmentVariable("GITHUB_TOKEN"))
                        .getOrElse("")
                }
            }
        }
        publications {
            create<MavenPublication>("mavenJava") {
                from(components["java"])
                pom {
                    name.set("IAM Risk SDK - ${project.name}")
                    description.set("Reusable Java IAM risk capabilities and optional integrations.")
                    url.set("https://github.com/manonworldrepository/oauth")
                    scm {
                        connection.set("scm:git:https://github.com/manonworldrepository/oauth.git")
                        url.set("https://github.com/manonworldrepository/oauth")
                    }
                }
            }
        }
    }
}