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

import com.davils.kore.core.outcome.Outcome
import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.asn1.BitString
import com.davils.krypt.asn1.Der
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.Verification
import com.davils.krypt.primitive.fixture.crypto
import com.davils.krypt.primitive.fixture.utf8
import com.davils.krypt.primitive.internal.Composite
import com.davils.krypt.primitive.internal.CompositeKeys
import com.davils.krypt.primitive.internal.KeyCodec
import com.davils.krypt.primitive.key.KeyFailure
import com.davils.krypt.primitive.key.KeyPair
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import kotlinx.io.bytestring.ByteString

private const val MESSAGE: String = "the composite signs this"

private val COMPOSITES: List<SignatureAlgorithm> =
    SignatureAlgorithm.entries.filter { algorithm -> algorithm.family == KeyFamily.CompositeMlDsa }

class CompositeSignatureTest : FunSpec({
    test("every composite ML-DSA signs and verifies where the platform takes an ML-DSA context") {
        COMPOSITES.filter { algorithm -> crypto.capabilities.supports(algorithm) }.forEach { algorithm ->
            val composite = checkNotNull(Composite.of(algorithm))
            val pair = crypto.keys.generate(composite.type)
            crypto.signatures.defaultFor(pair.publicKey.family, pair.publicKey.curve, pair.publicKey.bits) shouldBe
                algorithm
            val signature = crypto.signatures.sign(key = pair.privateKey, data = utf8(MESSAGE), algorithm = algorithm)
            crypto.signatures.verify(
                key = pair.publicKey,
                data = utf8(MESSAGE),
                signature = signature,
                algorithm = algorithm,
            ) shouldBe Verification.Valid
            crypto.signatures.verify(
                key = pair.publicKey,
                data = utf8("$MESSAGE!"),
                signature = signature,
                algorithm = algorithm,
            ) shouldBe Verification.Invalid
        }
    }

    test("a platform without an ML-DSA context refuses a composite with a hint and never falls back") {
        COMPOSITES.filterNot { algorithm -> crypto.capabilities.supports(algorithm) }.forEach { algorithm ->
            val composite = checkNotNull(Composite.of(algorithm))
            val failure = shouldThrow<UnsupportedAlgorithmException> {
                val pair = crypto.keys.generate(composite.type)
                crypto.signatures.sign(key = pair.privateKey, data = utf8(MESSAGE), algorithm = algorithm)
            }
            failure.hint.shouldNotBeNull()
            failure.message shouldContain "not available"
        }
    }

    test("a composite signature is valid only when both of its components are") {
        supportedPair()?.let { (algorithm, pair) ->
            val composite = checkNotNull(Composite.of(algorithm))
            val signature = crypto.signatures.sign(key = pair.privateKey, data = utf8(MESSAGE), algorithm = algorithm)
            val bytes = signature.toByteArray()
            listOf(0, composite.postQuantumOutputBytes - 1, composite.postQuantumOutputBytes + INSIDE, bytes.size - 1)
                .forEach { index ->
                    val tampered = bytes.copyOf().also { copy -> copy[index] = (copy[index] + 1).toByte() }
                    crypto.signatures.verify(
                        key = pair.publicKey,
                        data = utf8(MESSAGE),
                        signature = ByteString(tampered),
                        algorithm = algorithm,
                    ) shouldBe Verification.Invalid
                }
        }
    }

    test("a truncated, extended or split composite signature is refused") {
        supportedPair()?.let { (algorithm, pair) ->
            val composite = checkNotNull(Composite.of(algorithm))
            val signed = crypto.signatures.sign(key = pair.privateKey, data = utf8(MESSAGE), algorithm = algorithm)
            val bytes = signed.toByteArray()
            val candidates = listOf(
                bytes.copyOf(bytes.size - 1),
                bytes + byteArrayOf(0),
                bytes.copyOf(composite.postQuantumOutputBytes),
                bytes.copyOf(composite.postQuantumOutputBytes + 1),
                ByteArray(0),
            )
            candidates.forEach { candidate ->
                crypto.signatures.verify(
                    key = pair.publicKey,
                    data = utf8(MESSAGE),
                    signature = ByteString(candidate),
                    algorithm = algorithm,
                ) shouldBe Verification.Invalid
            }
        }
    }

    test("neither component of a composite signature passes as a signature of its own") {
        supportedPair()?.let { (algorithm, pair) ->
            val composite = checkNotNull(Composite.of(algorithm))
            val signed = crypto.signatures.sign(key = pair.privateKey, data = utf8(MESSAGE), algorithm = algorithm)
            val bytes = signed.toByteArray()
            val (postQuantumKey, traditionalKey) = checkNotNull(
                CompositeKeys.publicComponentsOf(composite, pair.publicKey),
            )
            val split = composite.postQuantumOutputBytes
            crypto.signatures.verify(
                key = postQuantumKey,
                data = utf8(MESSAGE),
                signature = ByteString(bytes.copyOf(split)),
                algorithm = composite.postQuantumSignature,
            ) shouldBe Verification.Invalid
            crypto.signatures.verify(
                key = traditionalKey,
                data = utf8(MESSAGE),
                signature = ByteString(bytes.copyOfRange(fromIndex = split, toIndex = bytes.size)),
                algorithm = composite.traditionalSignature,
            ) shouldBe Verification.Invalid
        }
    }

    test("a composite key survives its encodings and refuses another composite") {
        val composites = COMPOSITES.map { algorithm -> checkNotNull(Composite.of(algorithm)) }
        val supported = composites.filter { composite -> crypto.capabilities.supports(composite.type) }
        supported.forEach { composite ->
            val pair = crypto.keys.generate(composite.type)
            pair.publicKey.encoded.size shouldNotBe 0
            CompositeKeys.publicComponentsOf(composite, pair.publicKey).shouldNotBeNull()
            val decoded = crypto.keys.decodePublic(pair.publicKey.encoded).getOrNull()
            decoded shouldBe pair.publicKey
            val restored = crypto.keys.encodePrivate(pair.privateKey).use { encoding ->
                crypto.keys.decodePrivate(encoding).getOrNull()
            }
            restored.shouldNotBeNull().publicKey shouldBe pair.publicKey
            val other = Composite.entries.first { candidate -> candidate.isSignature && candidate != composite }
            CompositeKeys.publicComponentsOf(other, pair.publicKey) shouldBe null
        }
    }

    test("a composite public key of the wrong size or without an uncompressed point is malformed") {
        val composite = Composite.MlDsa87EcdsaP384
        val algorithm = Der.encode { sequence { objectIdentifier(composite.objectIdentifier) } }
        val point = ByteArray(composite.publicBytes)
        point[composite.postQuantumPublicBytes] = UNCOMPRESSED
        listOf(
            ByteArray(composite.publicBytes),
            point.copyOf(composite.publicBytes - 1),
            point + byteArrayOf(0),
            point.copyOf().also { raw -> raw[composite.postQuantumPublicBytes] = COMPRESSED },
        ).forEach { raw ->
            val spki = KeyCodec.spkiOf(algorithm = algorithm, publicBits = BitString(ByteString(raw)))
            crypto.keys.decodePublic(spki) shouldBe Outcome.Failure(KeyFailure.Malformed)
        }
        val accepted = KeyCodec.spkiOf(algorithm = algorithm, publicBits = BitString(ByteString(point)))
        val decoded = crypto.keys.decodePublic(accepted)
        decoded.getOrNull().shouldNotBeNull()
    }

    test("a composite private key whose components do not belong together is malformed") {
        supportedKeys()?.let { pair ->
            val other = crypto.keys.generate(KeyType.MlDsa87EcdsaP384)
            crypto.keys.pair(pair.privateKey, other.publicKey) shouldBe null
            crypto.keys.pair(pair.privateKey, pair.publicKey).shouldNotBeNull()
            val composite = Composite.MlDsa87EcdsaP384
            val (postQuantum, _) = checkNotNull(CompositeKeys.publicComponentsOf(composite, pair.publicKey))
            val (_, traditional) = checkNotNull(CompositeKeys.publicComponentsOf(composite, other.publicKey))
            val swapped = postQuantum.raw.toByteArray() + traditional.raw.toByteArray()
            val algorithm = Der.encode { sequence { objectIdentifier(composite.objectIdentifier) } }
            val spki = KeyCodec.spkiOf(algorithm = algorithm, publicBits = BitString(ByteString(swapped)))
            val mixed = checkNotNull(crypto.keys.decodePublic(spki).getOrNull())
            crypto.keys.pair(pair.privateKey, mixed) shouldBe null
        }
    }

    test("a composite private key with a short traditional part is malformed") {
        supportedKeys()?.let { pair ->
            val encoding = crypto.keys.encodePrivate(pair.privateKey)
            val truncated = encoding.reveal { bytes -> bytes.copyOf(bytes.size - TRADITIONAL_P384_BYTES - 1) }
            SecretBytes.adopt(truncated).use { secret ->
                crypto.keys.decodePrivate(secret).getOrNull() shouldBe null
            }
            encoding.destroy()
        }
    }
})

private const val TRADITIONAL_P384_BYTES: Int = 97
private const val COMPRESSED: Byte = 2
private const val UNCOMPRESSED: Byte = 4
private const val INSIDE: Int = 8

private suspend fun supportedPair(): Pair<SignatureAlgorithm, KeyPair>? {
    val algorithm = SignatureAlgorithm.MlDsa87EcdsaP384Sha512
    if (!crypto.capabilities.supports(algorithm)) return null
    return algorithm to crypto.keys.generate(KeyType.MlDsa87EcdsaP384)
}

private suspend fun supportedKeys(): KeyPair? {
    if (!crypto.capabilities.supports(KeyType.MlDsa87EcdsaP384)) return null
    return crypto.keys.generate(KeyType.MlDsa87EcdsaP384)
}
