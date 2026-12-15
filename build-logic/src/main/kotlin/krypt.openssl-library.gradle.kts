/*
 * Copyright 2026 Davils
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import org.jetbrains.kotlin.gradle.dsl.KotlinMultiplatformExtension
import org.jetbrains.kotlin.gradle.plugin.mpp.KotlinNativeTarget
import org.jetbrains.kotlin.konan.target.KonanTarget
import java.security.MessageDigest

plugins {
    id("krypt.kotlin-library")
}

val interop: Directory = layout.projectDirectory.dir("src/nativeInterop")
val vendoredHeaders: Directory = interop.dir("openssl")
val platformHeaders: Map<KonanTarget, String> = mapOf(
    KonanTarget.LINUX_X64 to "linux-x86_64",
    KonanTarget.MACOS_ARM64 to "darwin64-arm64-cc",
    KonanTarget.MINGW_X64 to "mingw64",
)

fun digestOf(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256").digest(file.readBytes())
    return digest.joinToString(separator = "") { byte -> "%02x".format(byte) }
}

fun verifyHeaders() {
    val listing = vendoredHeaders.file("SHA256SUMS").asFile
    val sums = listing.readLines().filter { line -> line.isNotBlank() }
    val altered = sums.filterNot { line ->
        val expected = line.substringBefore(" ")
        val path = line.substringAfter("  ").removePrefix("./")
        digestOf(vendoredHeaders.file(path).asFile) == expected
    }
    if (altered.isNotEmpty()) throw GradleException("The vendored OpenSSL headers differ from SHA256SUMS: $altered")
}

verifyHeaders()

val kotlinTargets = the<KotlinMultiplatformExtension>().targets
val nativeTargets = kotlinTargets.withType<KotlinNativeTarget>()

nativeTargets.configureEach {
    val platform = platformHeaders.getValue(konanTarget)
    val main = compilations.getByName("main")
    main.cinterops.create("openssl") {
        definitionFile = interop.file("cinterop/openssl.def")
        includeDirs(vendoredHeaders.dir(platform), vendoredHeaders.dir("include"))
    }
}
