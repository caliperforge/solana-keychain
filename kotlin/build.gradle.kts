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
    compileOnly("software.amazon.awssdk:kms:2.61.6")
    compileOnly("com.google.auth:google-auth-library-oauth2-http:1.61.0")
    testImplementation(kotlin("test"))
    testImplementation("com.google.auth:google-auth-library-oauth2-http:1.61.0")
    testImplementation("software.amazon.awssdk:kms:2.61.6")
    testImplementation("software.amazon.awssdk:sts:2.61.6")
    testImplementation("software.amazon.awssdk:sso:2.61.6")
    testImplementation("software.amazon.awssdk:ssooidc:2.61.6")
    testImplementation("software.amazon.awssdk:url-connection-client:2.61.6")
}

// The services parent pom adds both at runtime scope; url-connection-client stays the only SdkHttpService.
configurations.testRuntimeClasspath {
    exclude(module = "apache5-client")
    exclude(module = "netty-nio-client")
}

kotlin {
    jvmToolchain(17)
}

spotless {
    kotlin { ktlint() }
    kotlinGradle { ktlint() }
}

tasks.test {
    useJUnitPlatform { excludeTags("integration") }
}

tasks.register<Test>("integrationTest") {
    testClassesDirs = sourceSets["test"].output.classesDirs
    classpath = sourceSets["test"].runtimeClasspath
    useJUnitPlatform { includeTags("integration") }
    outputs.upToDateWhen { false }
}
