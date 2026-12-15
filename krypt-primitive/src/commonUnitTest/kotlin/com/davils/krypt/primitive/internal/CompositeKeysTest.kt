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

package com.davils.krypt.primitive.internal

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.asn1.Der
import com.davils.krypt.asn1.ObjectIdentifier
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.algorithm.EllipticCurve
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.fixture.crypto
import com.davils.krypt.primitive.key.KeyPair
import com.davils.krypt.primitive.key.PrivateKey
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlinx.io.bytestring.ByteString

private const val SEED_BYTES: Int = 32
private const val EDWARDS_BYTES: Int = 32
private const val P384_FIELD_BYTES: Int = 48
private const val ML_DSA_87_EXPANDED_BYTES: Int = 4_896

private val HANDLE: Any = Any()

private suspend fun generated(composite: Composite): KeyPair? {
    if (!crypto.capabilities.supports(composite.type)) return null
    return crypto.keys.generate(composite.type)
}

private fun ecPrivateKey(scalar: ByteArray, curve: EllipticCurve): ByteArray {
    val encoded = Der
        .encode {
            sequence {
                integer(1L)
                octetString(ByteString(scalar))
                explicit(0) { objectIdentifier(ObjectIdentifier.of(curve.objectIdentifier)) }
            }
        }
    return encoded.toByteArray()
}

class CompositeKeysTest : FunSpec({
    test("every composite key splits into its components and survives its encoding") {
        Composite.entries.forEach { composite ->
            generated(composite)?.let { pair ->
                val publics = CompositeKeys.publicComponentsOf(composite, pair.publicKey).shouldNotBeNull()
                publics.first.family shouldBe composite.postQuantum.family
                publics.second.curve shouldBe composite.traditional.curve
                val (postQuantum, traditional) = CompositeKeys.privateComponentsOf(composite, pair.privateKey)
                postQuantum.family shouldBe composite.postQuantum.family
                traditional.family shouldBe composite.traditional.family
                postQuantum.destroy()
                traditional.destroy()
                val restored = crypto.keys.encodePrivate(pair.privateKey).use { encoding ->
                    crypto.keys.decodePrivate(encoding).getOrNull()
                }
                restored.shouldNotBeNull().publicKey shouldBe pair.publicKey
                crypto.keys.pair(pair.privateKey, pair.publicKey).shouldNotBeNull()
                val other = crypto.keys.generate(composite.type)
                crypto.keys.pair(pair.privateKey, other.publicKey) shouldBe null
            }
        }
    }

    test("a traditional public key of the wrong size is refused") {
        Composite.entries.forEach { composite ->
            val raw = ByteString(ByteArray(composite.traditionalPublicBytes + 1))
            CompositeKeys.traditionalPublicOf(composite, raw) shouldBe null
        }
    }

    test("a private part is well formed only with a seed and a traditional key of its curve") {
        val ec = Composite.MlDsa87EcdsaP384
        val seed = ByteArray(SEED_BYTES)
        val scalar = ByteArray(P384_FIELD_BYTES) { 1 }
        val refused = listOf(
            ByteArray(0),
            seed,
            seed + byteArrayOf(1, 2, 3),
            seed + ecPrivateKey(scalar = scalar, curve = EllipticCurve.P256),
            seed + ecPrivateKey(scalar = scalar + byteArrayOf(1), curve = EllipticCurve.P384),
        )
        refused.forEach { octets -> CompositeKeys.isWellFormed(ec, ByteString(octets)) shouldBe false }
        CompositeKeys.isWellFormed(ec, ByteString(seed + ecPrivateKey(scalar, EllipticCurve.P384))) shouldBe true
        val edwards = Composite.MlDsa65Ed25519
        CompositeKeys.isWellFormed(edwards, ByteString(seed + ByteArray(EDWARDS_BYTES - 1))) shouldBe false
        CompositeKeys.isWellFormed(edwards, ByteString(seed + ByteArray(EDWARDS_BYTES))) shouldBe true
    }

    test("a composite is composed only of an ML-DSA seed and a traditional key of its kind") {
        generated(Composite.MlDsa87EcdsaP384)?.let { pair ->
            val edwards = crypto.keys.generate(KeyType.Ed25519)
            val (postQuantum, traditional) = CompositeKeys.privateComponentsOf(
                Composite.MlDsa87EcdsaP384,
                pair.privateKey,
            )
            val publics = checkNotNull(CompositeKeys.publicComponentsOf(Composite.MlDsa87EcdsaP384, pair.publicKey))
            val postQuantumPair = KeyPair(publicKey = publics.first, privateKey = postQuantum)
            val traditionalPair = KeyPair(publicKey = publics.second, privateKey = traditional)
            shouldThrow<UnsupportedAlgorithmException> {
                CompositeKeys.compose(Composite.MlDsa87EcdsaP384, postQuantum = edwards, traditional = traditionalPair)
            }
            shouldThrow<UnsupportedAlgorithmException> {
                CompositeKeys.compose(Composite.MlDsa87EcdsaP384, postQuantum = postQuantumPair, traditional = edwards)
            }
            val composed = CompositeKeys.compose(
                Composite.MlDsa87EcdsaP384,
                postQuantum = postQuantumPair,
                traditional = traditionalPair,
            )
            composed.publicKey shouldBe pair.publicKey
        }
    }

    test("a composite private key that carries a public key of another is malformed") {
        generated(Composite.MlDsa87EcdsaP384)?.let { pair ->
            val other = crypto.keys.generate(KeyType.MlDsa87EcdsaP384)
            val raw = other.publicKey.raw.toByteArray()
            val mixed = crypto.keys.encodePrivate(pair.privateKey).use { encoding ->
                encoding.reveal { bytes -> bytes.copyOf(bytes.size - raw.size) + raw }
            }
            SecretBytes.adopt(mixed).use { secret -> crypto.keys.decodePrivate(secret).getOrNull() } shouldBe null
        }
    }

    test("a composite ML-KEM refuses a foreign public key and an ephemeral key that is no point") {
        val composite = Composite.MlKem1024P384
        generated(composite)?.let { pair ->
            val foreign = crypto.keys.generate(KeyType.Ed25519)
            shouldThrow<IllegalArgumentException> {
                crypto.backend.encapsulate(KemAlgorithm.MlKem1024P384, foreign.publicKey)
            }
            val (_, encapsulated) = crypto.backend.encapsulate(KemAlgorithm.MlKem1024P384, pair.publicKey)
            val split = composite.postQuantumOutputBytes
            val pointless = encapsulated.copyOf().also { bytes -> bytes.fill(0, fromIndex = split) }
            crypto.backend.decapsulate(KemAlgorithm.MlKem1024P384, pair.privateKey, pointless) shouldBe null
        }
    }

    test("a composite private key splits only into the components of its own composite") {
        generated(Composite.MlDsa65Ed25519)?.let { pair ->
            shouldThrow<IllegalStateException> {
                CompositeKeys.privateComponentsOf(Composite.MlDsa87EcdsaP384, pair.privateKey)
            }
        }
    }

    test("a composite key without an encoding has no components and composes nothing") {
        generated(Composite.MlDsa87EcdsaP384)?.let { pair ->
            val composite = Composite.MlDsa87EcdsaP384
            val opaque = PrivateKey.ofPlatform(publicKey = pair.publicKey, platformHandle = HANDLE)
            shouldThrow<IllegalStateException> { CompositeKeys.privateComponentsOf(composite, opaque) }
            val (postQuantum, traditional) = CompositeKeys.privateComponentsOf(composite, pair.privateKey)
            val publics = checkNotNull(CompositeKeys.publicComponentsOf(composite, pair.publicKey))
            val opaquePostQuantumKey = PrivateKey.ofPlatform(publicKey = publics.first, platformHandle = HANDLE)
            val opaqueTraditionalKey = PrivateKey.ofPlatform(publicKey = publics.second, platformHandle = HANDLE)
            val opaquePostQuantum = KeyPair(publics.first, opaquePostQuantumKey)
            val opaqueTraditional = KeyPair(publics.second, opaqueTraditionalKey)
            shouldThrow<UnsupportedAlgorithmException> {
                CompositeKeys.compose(
                    composite,
                    postQuantum = opaquePostQuantum,
                    traditional = KeyPair(publics.second, traditional),
                )
            }
            shouldThrow<UnsupportedAlgorithmException> {
                CompositeKeys.compose(
                    composite,
                    postQuantum = KeyPair(publics.first, postQuantum),
                    traditional = opaqueTraditional,
                )
            }
        }
    }

    test("an ML-DSA key in the form with seed and expanded key composes from its seed") {
        generated(Composite.MlDsa87EcdsaP384)?.let { pair ->
            val composite = Composite.MlDsa87EcdsaP384
            val (postQuantum, traditional) = CompositeKeys.privateComponentsOf(composite, pair.privateKey)
            val publics = checkNotNull(CompositeKeys.publicComponentsOf(composite, pair.publicKey))
            val encoding = checkNotNull(postQuantum.encodingOrNull())
            val seed = encoding.reveal { bytes ->
                bytes.copyOfRange(
                    fromIndex = bytes.size - SEED_BYTES,
                    toIndex = bytes.size,
                )
            }
            val both = Der.encode {
                sequence {
                    octetString(ByteString(seed))
                    octetString(ByteString(ByteArray(ML_DSA_87_EXPANDED_BYTES)))
                }
            }
            val algorithm = Der.encode { sequence { objectIdentifier(composite.postQuantumObjectIdentifier) } }
            val pkcs8 = KeyCodec.pkcs8Of(algorithm = algorithm, privateKey = both)
            val expanded = SecretBytes.adopt(pkcs8.toByteArray()).use { encoded ->
                checkNotNull(PrivateKey.decode(encoded).getOrNull())
            }
            val composed = CompositeKeys.compose(
                composite,
                postQuantum = KeyPair(publics.first, expanded),
                traditional = KeyPair(publics.second, traditional),
            )
            composed.publicKey shouldBe pair.publicKey
            val restored = CompositeKeys.privateComponentsOf(composite, composed.privateKey)
            restored.first.encodingOrNull().shouldNotBeNull()
        }
    }

    test("a composite is never composed of a seed of another size or a traditional key of another kind") {
        generated(Composite.MlDsa65Ed25519)?.let { pair ->
            val composite = Composite.MlDsa65Ed25519
            val (postQuantum, traditional) = CompositeKeys.privateComponentsOf(composite, pair.privateKey)
            val publics = checkNotNull(CompositeKeys.publicComponentsOf(composite, pair.publicKey))
            val postQuantumPair = KeyPair(publics.first, postQuantum)
            val traditionalPair = KeyPair(publics.second, traditional)
            val foreignTraditional = listOf(
                KeyType.Ed448,
                KeyType.P256,
            ).filter { type -> crypto.capabilities.supports(type) }
            foreignTraditional.forEach { type ->
                shouldThrow<UnsupportedAlgorithmException> {
                    CompositeKeys.compose(
                        composite,
                        postQuantum = postQuantumPair,
                        traditional = crypto.keys.generate(type),
                    )
                }
            }
            if (crypto.capabilities.supports(KeyType.MlKem1024)) {
                shouldThrow<UnsupportedAlgorithmException> {
                    CompositeKeys.compose(
                        composite,
                        postQuantum = crypto.keys.generate(KeyType.MlKem1024),
                        traditional = traditionalPair,
                    )
                }
            }
        }
    }
})
