plugins {
    `kotlin-dsl`
    `java-gradle-plugin`
    `maven-publish`
}

group = "dev.keepsync"
version = "0.1.0"

repositories {
    mavenCentral()
    google()
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

gradlePlugin {
    plugins {
        create("keepsync") {
            id = "dev.keepsync.gradle"
            implementationClass = "dev.keepsync.gradle.KeepSyncPlugin"
            displayName = "KeepSync Gradle Plugin"
            description = "Linker-GC-safe native keep-marker scanner and R8/shader rule synthesizer (AGP 8/9/10 compatible)."
        }
    }
}
