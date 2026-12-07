// Internal publishing/resolution through Google Artifact Registry is opt-in.
// The plugin is only put on the build classpath (and applied) when the
// `internalRepoUrl` Gradle property uses the `artifactregistry://` scheme, so
// public consumers of this library never need to resolve it.
buildscript {
    val internalRepoUrl = project.findProperty("internalRepoUrl") as String?
    if (internalRepoUrl?.startsWith("artifactregistry://") == true) {
        repositories {
            gradlePluginPortal()
        }
        dependencies {
            classpath("com.google.cloud.artifactregistry:artifactregistry-gradle-plugin:2.2.0")
        }
    }
}

plugins {
    java
    idea
    `java-library`
    `maven-publish`
}

val internalName = providers.gradleProperty("internalName")
val internalUrl = providers.gradleProperty("internalRepoUrl")
val useInternalRepo = internalName.isPresent && internalUrl.isPresent

if (internalUrl.orNull?.startsWith("artifactregistry://") == true) {
    apply(plugin = "com.google.cloud.artifactregistry.gradle-plugin")
}

val semver = "2.0.0"

group = "com.mimiclone"
version = "$semver-SNAPSHOT"

// Compile against the Java 25 API using whichever JDK (25 or newer) runs the build.
// Java 25 is the minimum because the library uses the Foreign Function & Memory API (java.lang.foreign)
// to keep secret values in native memory that is wiped before it is freed.
// No vendor-pinned toolchain: any distribution (Temurin, Corretto, Zulu, Homebrew, ...) works.
val javaRelease = 25

java {
    withJavadocJar()
    withSourcesJar()
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(javaRelease)
    options.encoding = "UTF-8"
}

tasks.withType<Javadoc>().configureEach {
    (options as StandardJavadocDocletOptions).apply {
        encoding = "UTF-8"
        addBooleanOption("Xdoclint:all,-missing", true)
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
        if (useInternalRepo) {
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

    if (useInternalRepo) {
        maven {
            name = internalName.get()
            url = uri(internalUrl.get())
        }
    }

    mavenCentral()
}

dependencies {
    compileOnly("org.projectlombok:lombok:1.18.48")
    annotationProcessor("org.projectlombok:lombok:1.18.48")
    testAnnotationProcessor("org.projectlombok:lombok:1.18.48")
    testCompileOnly("org.projectlombok:lombok:1.18.48")
    testImplementation(platform("org.junit:junit-bom:5.13.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testImplementation("com.fasterxml.jackson.core:jackson-databind:2.18.12")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.named<Test>("test") {
    useJUnitPlatform()
    minHeapSize = "128m"
    maxHeapSize = "2048m"
}
