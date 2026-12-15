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

@file:OptIn(ExperimentalForeignApi::class)

package com.davils.krypt.primitive.internal

import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.AsymmetricEncryptionAlgorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyAgreementAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.KeyWrapAlgorithm
import com.davils.krypt.core.algorithm.MacAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.internal.openssl.ERR_peek_error
import com.davils.krypt.primitive.internal.openssl.EVP_PKEY_PUBLIC_KEY
import com.davils.krypt.primitive.internal.openssl.OPENSSL_version_major
import com.davils.krypt.primitive.internal.openssl.OPENSSL_version_minor
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.string.shouldStartWith
import kotlinx.cinterop.ExperimentalForeignApi

private const val MINIMUM_MINOR: UInt = 5u
private val hostile: ByteArray = byteArrayOf(
    0x30,
    0x82.toByte(),
    0xde.toByte(),
    0xad.toByte(),
    0xbe.toByte(),
    0xef.toByte(),
)
private const val EMPTY_SHA256: String = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
private const val AES_128_KEY: Int = 16
private const val GCM_NONCE: Int = 12

private fun hexOf(bytes: ByteArray): String = bytes.joinToString(separator = "") { byte ->
    val digits = byte.toUByte().toString(radix = 16)
    digits.padStart(length = 2, padChar = '0')
}

private val hasPostQuantum: Boolean
    get() = OPENSSL_version_major() > 3u || OPENSSL_version_minor() >= MINIMUM_MINOR

private val LAYERED_FAMILIES: Set<KeyFamily> = setOf(
    KeyFamily.MlDsa,
    KeyFamily.MlKem,
    KeyFamily.CompositeMlDsa,
    KeyFamily.CompositeMlKem,
)

private val BACKEND_FAMILIES: Set<KeyFamily> = KeyFamily.entries.toSet() - LAYERED_FAMILIES

class OpenSslBackendTest : FunSpec({
    test("the runtime is libcrypto 3 or newer and names its version") {
        OpenSslRuntime.requireModern()
        OpenSslRuntime.version shouldStartWith "OpenSSL"
    }

    test("every classical algorithm of the catalogue is present and the post-quantum ones from OpenSSL 3.5 on") {
        val classical = DigestAlgorithm.entries +
            MacAlgorithm.entries +
            AeadAlgorithm.entries +
            KeyWrapAlgorithm.entries +
            KdfAlgorithm.entries +
            KeyAgreementAlgorithm.entries +
            AsymmetricEncryptionAlgorithm.entries
        classical.filterNot(OpenSslProbes::supports) shouldBe emptyList()
        val signatures = SignatureAlgorithm.entries.filter { algorithm -> algorithm.family in BACKEND_FAMILIES }
        signatures.filterNot(OpenSslProbes::supports) shouldBe emptyList()
        val kems = KemAlgorithm.entries.filter { algorithm -> algorithm.family in BACKEND_FAMILIES }
        kems.filterNot(OpenSslProbes::supports) shouldBe emptyList()
        val lattices = KemAlgorithm.entries.filter { algorithm -> algorithm.family == KeyFamily.MlKem } +
            SignatureAlgorithm.entries.filter { algorithm -> algorithm.family == KeyFamily.MlDsa }
        lattices.map(OpenSslProbes::supports).distinct() shouldBe listOf(hasPostQuantum)
        val types = KeyType.entries.filter { type -> type.family in BACKEND_FAMILIES }
        types.filterNot(OpenSslProbes::supports) shouldBe emptyList()
    }

    test("a refusal names the operation, hides the input and clears the error queue") {
        val refusal = shouldThrow<OpenSslRefusal> {
            OpenSslKeys.decode(
                der = hostile,
                structure = "SubjectPublicKeyInfo",
                selection = EVP_PKEY_PUBLIC_KEY,
            )
        }
        val message = refusal.message.orEmpty()
        message shouldStartWith "OpenSSL refused to decode a key"
        message shouldNotContain hexOf(hostile)
        ERR_peek_error().toLong() shouldBe 0L
    }

    test("an incremental digest finishes repeatedly and frees its handles once") {
        val digest = OpenSslDigest(DigestAlgorithm.Sha256)
        val result = digest.use { open ->
            val first = open.finish()
            open.update(bytes = ByteArray(0), offset = 0, length = 0)
            first to open.finish()
        }
        hexOf(result.first) shouldBe EMPTY_SHA256
        hexOf(result.second) shouldBe EMPTY_SHA256
        val handles = DigestHandles.of(DigestAlgorithm.Sha256)
        handles.free()
        handles.free()
        shouldThrow<IllegalArgumentException> { OpenSslDigest(DigestAlgorithm.Sha256).update(ByteArray(1), 1, 1) }
    }

    test("a cipher OpenSSL does not know is unsupported and a key of the wrong length never reaches it") {
        shouldThrow<UnsupportedAlgorithmException> { OpenSslCipher.with("KRYPT-NONE", "KRYPT-NONE") { } }
        shouldThrow<IllegalArgumentException> {
            OpenSslCipher.with(OpenSslNames.aead(AeadAlgorithm.Aes256Gcm), "AES-256-GCM") { cipher ->
                cipher.start(key = ByteArray(AES_128_KEY), iv = ByteArray(GCM_NONCE), isEncrypting = true)
            }
        }
        shouldThrow<IllegalArgumentException> {
            OpenSslCipher.with(OpenSslNames.aead(AeadAlgorithm.Aes128Gcm), "AES-128-GCM") { cipher ->
                cipher.start(key = ByteArray(AES_128_KEY), iv = ByteArray(AES_128_KEY), isEncrypting = true)
            }
        }
    }
})
