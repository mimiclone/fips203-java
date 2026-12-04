plugins {
    java
    idea
    `java-library`
    `maven-publish`
    id("com.google.cloud.artifactregistry.gradle-plugin") version "2.2.0"
}

val semver = "1.0.1"

group = "com.mimiclone"
version = "$semver-SNAPSHOT"

java {
    sourceCompatibility = JavaVersion.VERSION_21
    withJavadocJar()
    withSourcesJar()
    toolchain {
        languageVersion = JavaLanguageVersion.of(21)
        vendor = JvmVendorSpec.ADOPTIUM
    }
}

idea {
    module {
        isDownloadJavadoc = true
        isDownloadSources = true
    }
}

publishing {

    publications {
        create<MavenPublication>("fips203-java") {
            groupId = "com.mimiclone"
            artifactId = "fips203-java"
            version = semver
            from(components["java"])
        }
    }

    repositories {
        val internalName = providers.gradleProperty("internalName")
        val internalUrl = providers.gradleProperty("internalRepoUrl")
        if (internalName.isPresent && internalUrl.isPresent) {
            maven {
                name = internalName.get()
                url = uri(internalUrl.get())
            }
        }
    }

}

configurations {
    compileOnly {
        extendsFrom(configurations.annotationProcessor.get())
    }
}

repositories {

    val internalName = providers.gradleProperty("internalName")
    val internalUrl = providers.gradleProperty("internalRepoUrl")
    if (internalName.isPresent && internalUrl.isPresent) {
        maven {
            name = internalName.get()
            url = uri(internalUrl.get())
        }
    }

    mavenLocal()
    mavenCentral()
}

dependencies {
    compileOnly("org.projectlombok:lombok:1.18.34")
    annotationProcessor("org.projectlombok:lombok:1.18.34")
    testAnnotationProcessor("org.projectlombok:lombok:1.18.34")
    testCompileOnly("org.projectlombok:lombok:1.18.34")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.3")
    testImplementation("com.fasterxml.jackson.core:jackson-databind:2.18.12")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.named<Test>("test") {
    useJUnitPlatform()
    minHeapSize = "128m"
    maxHeapSize = "2048m"
}
