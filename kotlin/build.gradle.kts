plugins {
    kotlin("jvm") version "2.2.20"
    `java-library-distribution`
    id("com.diffplug.spotless") version "8.0.0"
}

repositories {
    mavenCentral()
}

dependencies {
    implementation("org.bouncycastle:bcprov-jdk18on:1.81")
    listOf("kms", "sts", "sso").forEach {
        implementation("software.amazon.awssdk:$it:2.60.0") {
            exclude(group = "software.amazon.awssdk", module = "apache5-client")
            exclude(group = "software.amazon.awssdk", module = "netty-nio-client")
        }
    }
    implementation("software.amazon.awssdk:url-connection-client:2.60.0")
    implementation("com.google.cloud:google-cloud-kms:2.106.0")
    implementation("com.google.auth:google-auth-library-oauth2-http:1.58.0")
    testImplementation(kotlin("test"))
}

kotlin {
    jvmToolchain(17)
}

spotless {
    kotlin { ktlint() }
    kotlinGradle { ktlint() }
}

tasks.test {
    useJUnitPlatform()
}
