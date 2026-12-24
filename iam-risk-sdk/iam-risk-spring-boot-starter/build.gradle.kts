plugins {
    `java-library`
    id("com.vanniktech.maven.publish")
}

mavenPublishing {
    publishToMavenCentral()
    signAllPublications()
    coordinates(group.toString(), project.name, version.toString())
    pom {
        name.set("IAM Risk SDK - ${project.name}")
        description.set("Reusable Java IAM risk capabilities and optional integrations.")
        url.set("https://github.com/manonworldrepository/oauth")
        licenses {
            license {
                name.set("Apache License, Version 2.0")
                url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                distribution.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
            }
        }
        developers {
            developer {
                id.set("manonworldrepository")
                name.set("manonworldrepository")
                url.set("https://github.com/manonworldrepository")
            }
        }
        scm {
            url.set("https://github.com/manonworldrepository/oauth")
            connection.set("scm:git:https://github.com/manonworldrepository/oauth.git")
            developerConnection.set("scm:git:ssh://git@github.com/manonworldrepository/oauth.git")
        }
    }
}

dependencies {
    api(platform("org.springframework.boot:spring-boot-dependencies:4.2.1"))
    api(project(":iam-risk-core"))
    api("org.springframework.boot:spring-boot-autoconfigure")
    api("org.springframework.security:spring-security-core")
    api("org.springframework.security:spring-security-web")
    implementation("org.springframework:spring-aop")
    implementation("org.aspectj:aspectjweaver")
    compileOnly("jakarta.servlet:jakarta.servlet-api")
    testImplementation("org.springframework:spring-test")
    testImplementation("jakarta.servlet:jakarta.servlet-api")
}