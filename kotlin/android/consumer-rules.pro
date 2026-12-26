# SPDX-License-Identifier: Apache-2.0
# The ratchet binding: kept for R8 in any app that depends on this module.
# UniFFI's generated Kotlin calls Rust through JNA, which binds methods of the
# UniffiLib interfaces and the fields of Structure subclasses (RustBuffer,
# ForeignBytes, callback vtables) BY NAME via reflection. Renaming or removing
# any of them breaks the native calls at runtime, not at build time.
-keep class com.pinkybloom.ratchet.ffi.** { *; }
-keep interface com.pinkybloom.ratchet.ffi.** { *; }
# JNA itself (also kept by the apps' own rules; repeated
# here so this module is safe in an app that does not have those lines).
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-dontwarn java.awt.**
