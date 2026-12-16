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

package com.davils.krypt.primitive.signature

import com.davils.kore.core.outcome.failureOrNull
import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.core.policy.AlgorithmUse
import com.davils.krypt.core.policy.CryptoPolicy
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.Verification
import com.davils.krypt.primitive.fixture.crypto
import com.davils.krypt.primitive.fixture.hex
import com.davils.krypt.primitive.fixture.utf8
import com.davils.krypt.primitive.key.KeyFailure
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import kotlinx.io.bytestring.ByteString

private const val MESSAGE: String = "signed by a hash-based signature"
private const val PARAMETER_SETS: Int = 12
private const val ALGORITHM_IDENTIFIER: String = "06096086480165030403"
private const val SHA2_128S_ARC: Int = 20
private const val SHA2_128S_PUBLIC: Int = 32
private const val SIGNATURES: Int = 2
private const val SHA2_128S_PRIVATE: Int = 64
private const val BITS_PER_BYTE: Int = 8

private val SIGNATURE_SIZES: Map<String, Int> = mapOf(
    "Small128" to 7_856,
    "Fast128" to 17_088,
    "Small192" to 16_224,
    "Fast192" to 35_664,
    "Small256" to 29_792,
    "Fast256" to 49_856,
)

private val TYPES: List<KeyType> = KeyType.entries.filter { type -> type.family == KeyFamily.SlhDsa }

private fun twoDigits(value: Int): String = value.toString(radix = 16).padStart(length = 2, padChar = '0')

private fun spkiOf(arc: Int, keyBytes: Int): ByteString {
    val identifier = ALGORITHM_IDENTIFIER + twoDigits(arc)
    val algorithm = "30" + twoDigits(identifier.length / SIGNATURES) + identifier
    val bits = "03" + twoDigits(keyBytes + 1) + "00" + "00".repeat(keyBytes)
    val body = algorithm + bits
    return hex("30" + twoDigits(body.length / SIGNATURES) + body)
}

private fun publicBytesOf(type: KeyType): Int = SignatureAlgorithm.valueOf(type.name).securityBits / BITS_PER_BYTE * 2

private fun sizeOf(type: KeyType): Int {
    val size = SIGNATURE_SIZES.entries.first { (suffix, _) -> type.name.endsWith(suffix) }
    return size.value
}

private suspend fun exercise(type: KeyType) {
    val algorithm = SignatureAlgorithm.valueOf(type.name)
    val pair = crypto.keys.generate(type)
    val public = crypto.keys.decodePublic(pair.publicKey.encoded)
    val decoded = public.getOrNull().shouldNotBeNull()
    decoded.bits shouldBe type.bits
    val signature = crypto.signatures.sign(key = pair.privateKey, data = utf8(MESSAGE))
    signature.size shouldBe sizeOf(type)
    crypto.signatures.verify(key = decoded, data = utf8(MESSAGE), signature = signature) shouldBe Verification.Valid
    val tampered = crypto.signatures.verify(key = decoded, data = utf8("$MESSAGE!"), signature = signature)
    tampered shouldNotBe Verification.Valid
    val encoded = crypto.keys.encodePrivate(pair.privateKey)
    val private = crypto.keys.decodePrivate(encoded)
    val restored = private.getOrNull().shouldNotBeNull()
    val again = crypto.signatures.sign(key = restored, data = utf8(MESSAGE), algorithm = algorithm)
    crypto.signatures.verify(key = pair.publicKey, data = utf8(MESSAGE), signature = again) shouldBe Verification.Valid
}

private fun pkcs8Of(privateBytes: Int, claim: String?): SecretBytes {
    val version = "02010" + (claim?.let { "1" } ?: "0")
    val algorithm = ALGORITHM_IDENTIFIER + twoDigits(SHA2_128S_ARC)
    val privateKey = "04" + twoDigits(privateBytes) + "00".repeat(privateBytes)
    val zeros = "00".repeat(SHA2_128S_PUBLIC - 1)
    val publicKey = claim?.let { last -> "81" + twoDigits(SHA2_128S_PUBLIC + 1) + "00" + zeros + last }
    val body = version + "30" + twoDigits(algorithm.length / SIGNATURES) + algorithm + privateKey + publicKey.orEmpty()
    return SecretBytes.copyOf(hex("30" + twoDigits(body.length / SIGNATURES) + body))
}

private suspend fun refusesToPair(key: PrivateKey, public: PublicKey) {
    key.family shouldBe KeyFamily.SlhDsa
    shouldThrow<UnsupportedAlgorithmException> { crypto.keys.pair(privateKey = key, publicKey = public) }
}

private suspend fun refused(type: KeyType) {
    val refusal = shouldThrow<UnsupportedAlgorithmException> { crypto.keys.generate(type) }
    refusal.hint.shouldNotBeNull() shouldContain "provider(...)"
    val key = crypto.keys.decodePublic(spkiOf(arc = type.bits, keyBytes = publicBytesOf(type))).getOrNull()
    val verifying = shouldThrow<UnsupportedAlgorithmException> {
        crypto.signatures.verify(key = key.shouldNotBeNull(), data = utf8(MESSAGE), signature = utf8(MESSAGE))
    }
    verifying.hint shouldBe refusal.hint
}

class SlhDsaTest : FunSpec({
    test("the twelve parameter sets of FIPS 205 are post-quantum signatures of their own family") {
        TYPES.size shouldBe PARAMETER_SETS
        TYPES.map { type -> type.bits } shouldBe (SHA2_128S_ARC until SHA2_128S_ARC + PARAMETER_SETS).toList()
        TYPES.forEach { type ->
            val algorithm = SignatureAlgorithm.valueOf(type.name)
            algorithm.family shouldBe KeyFamily.SlhDsa
            algorithm.isPostQuantum shouldBe true
            algorithm.isFipsApproved shouldBe true
            algorithm.digest.shouldBeNull()
            crypto.signatures.defaultFor(family = type.family, curve = null, bits = type.bits) shouldBe algorithm
        }
    }

    test("every parameter set signs, verifies and round-trips where the platform has it, and is refused elsewhere") {
        TYPES.forEach { type ->
            when (crypto.capabilities.supports(type)) {
                true -> exercise(type)
                false -> refused(type)
            }
        }
    }

    test("a public key of the size of its parameter set decodes, any other size is refused") {
        val decoded = crypto.keys.decodePublic(spkiOf(arc = SHA2_128S_ARC, keyBytes = SHA2_128S_PUBLIC))
        decoded.getOrNull().shouldNotBeNull().family shouldBe KeyFamily.SlhDsa
        val short = crypto.keys.decodePublic(spkiOf(arc = SHA2_128S_ARC, keyBytes = SHA2_128S_PUBLIC - 1))
        short.getOrNull().shouldBeNull()
        val long = crypto.keys.decodePublic(spkiOf(arc = SHA2_128S_ARC, keyBytes = SHA2_128S_PUBLIC + 1))
        long.getOrNull().shouldBeNull()
    }

    test("a private key holds its public key in its last half, which a claimed public key must match") {
        val key = crypto.keys.decodePrivate(pkcs8Of(privateBytes = SHA2_128S_PRIVATE, claim = null))
        val foreign = crypto.keys.decodePublic(spkiOf(arc = SHA2_128S_ARC, keyBytes = SHA2_128S_PUBLIC))
        val public = foreign.getOrNull().shouldNotBeNull()
        when (crypto.capabilities.supports(KeyType.SlhDsaSha2Small128)) {
            true -> key.failureOrNull() shouldBe KeyFailure.Malformed
            false -> refusesToPair(key = key.getOrNull().shouldNotBeNull(), public = public)
        }
        val short = crypto.keys.decodePrivate(pkcs8Of(privateBytes = SHA2_128S_PRIVATE - 1, claim = null))
        short.failureOrNull() shouldBe KeyFailure.Malformed
        val claimed = crypto.keys.decodePrivate(pkcs8Of(privateBytes = SHA2_128S_PRIVATE, claim = "01"))
        claimed.failureOrNull() shouldBe KeyFailure.Malformed
    }

    test("a number that names no parameter set has no signature") {
        shouldThrow<IllegalArgumentException> {
            crypto.signatures.defaultFor(family = KeyFamily.SlhDsa, curve = null, bits = SHA2_128S_ARC - 1)
        }
    }

    test("CNSA 2.0 permits no SLH-DSA, the other profiles permit every parameter set") {
        TYPES.forEach { type ->
            val algorithm = SignatureAlgorithm.valueOf(type.name)
            CryptoPolicy.Cnsa2.permits(algorithm, AlgorithmUse.Verify) shouldBe false
            CryptoPolicy.Modern.permits(algorithm, AlgorithmUse.Protect) shouldBe true
            CryptoPolicy.Fips.permits(algorithm, AlgorithmUse.Protect) shouldBe true
            CryptoPolicy.Compatible.permits(algorithm, AlgorithmUse.Protect) shouldBe true
        }
    }
})
