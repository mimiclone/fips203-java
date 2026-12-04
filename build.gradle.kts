plugins {
    java
    idea
    `java-library`
    `maven-publish`
    id("com.google.cloud.artifactregistry.gradle-plugin") version "2.2.0"
}

group = "com.mimiclone"
version = "1.0.1-SNAPSHOT"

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
            version = "1.0.0"
            from(components["java"])
        }
    }

    repositories {
        maven {
            name = "mimiclone-prod-maven-repo"
            url = uri("artifactregistry://us-west2-maven.pkg.dev/mimiclone-prod/mimiclone-prod-maven-repo")
        }
    }
}

configurations {
    compileOnly {
        extendsFrom(configurations.annotationProcessor.get())
    }
}

repositories {
    maven {
        name = "mimiclone-prod-maven-repo"
        url = uri("artifactregistry://us-west2-maven.pkg.dev/mimiclone-prod/mimiclone-prod-maven-repo")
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
