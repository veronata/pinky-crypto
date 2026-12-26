// SPDX-License-Identifier: Apache-2.0
//
// Plain Kotlin/JVM build of the Android code (the Android-only Keystore store is in android/, not
// built here; see README.md). The Android apps use the same library,
// Tink, through its Android artifact (`com.google.crypto.tink:tink-android:1.18.0`); the JVM
// artifact below has the same `com.google.crypto.tink.subtle.X25519` / `Hkdf` classes.
// AES-GCM, HMAC and SHA-256 come from the JDK (javax.crypto / java.security), as in the apps.
plugins {
    kotlin("jvm") version "2.3.21"
}

dependencies {
    implementation("com.google.crypto.tink:tink:1.18.0")
    // The UniFFI binding to the Rust crate (com.pinkybloom.ratchet.ffi) reaches it through JNA. The
    // Android apps use the AAR (`net.java.dev.jna:jna:5.19.1@aar`), the same classes.
    implementation("net.java.dev.jna:jna:5.19.1")
    // org.json is part of Android; on the JVM it is a library (psk_v2's confirm check, olm_v1's records).
    implementation("org.json:json:20240303")
    testImplementation("junit:junit:4.13.2")
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.test {
    // The vectors live at the repository root, one level up. Declared as an input so that a
    // changed vector file re-runs the tests instead of leaving the task "up to date".
    val vectors = rootDir.resolve("../vectors").canonicalFile
    inputs.dir(vectors).withPropertyName("vectors")
    systemProperty("pinky.vectors", vectors.path)
    // The Olm tests load the host build of ../rust (rust/build-host.sh); they are skipped without it.
    val hostLib = rootDir.resolve("../rust/target/release").canonicalFile
    systemProperty("jna.library.path", hostLib.path)
    systemProperty("pinkyRatchet.hostLibDir", hostLib.path)
    // -PwriteOlmVectors regenerates vectors/olm-v1-transcript-android.json.
    systemProperty("pinkyRatchet.writeOlmVectors", (project.findProperty("writeOlmVectors") != null).toString())
    testLogging {
        events("failed")
        showStandardStreams = false
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}
