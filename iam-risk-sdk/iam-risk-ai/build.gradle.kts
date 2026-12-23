plugins {
    `java-library`
}

dependencies {
    api(platform("org.springframework.boot:spring-boot-dependencies:4.2.1"))
    api(project(":iam-risk-core"))
    implementation("com.fasterxml.jackson.core:jackson-databind")
}