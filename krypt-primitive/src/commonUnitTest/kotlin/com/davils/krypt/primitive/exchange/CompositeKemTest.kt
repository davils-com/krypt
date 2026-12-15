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

package com.davils.krypt.primitive.exchange

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.asn1.Der
import com.davils.krypt.asn1.Tag
import com.davils.krypt.asn1.readRemaining
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.primitive.fixture.crypto
import com.davils.krypt.primitive.fixture.utf8
import com.davils.krypt.primitive.internal.Composite
import com.davils.krypt.primitive.key.KeyPair
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import kotlinx.io.bytestring.ByteString

private const val MESSAGE: String = "the composite encapsulates this"

private val COMPOSITES: List<KemAlgorithm> =
    KemAlgorithm.entries.filter { algorithm -> algorithm.family == KeyFamily.CompositeMlKem }

class CompositeKemTest : FunSpec({
    test("every composite ML-KEM encapsulates and decapsulates where the platform has its parts") {
        COMPOSITES.filter { algorithm -> crypto.capabilities.supports(algorithm) }.forEach { algorithm ->
            val composite = checkNotNull(Composite.of(algorithm))
            val recipient = crypto.keys.generate(composite.type)
            crypto.kems.defaultFor(recipient.publicKey) shouldBe algorithm
            val encapsulation = crypto.kems.encapsulate(recipient.publicKey)
            encapsulation.encapsulated.size shouldBe composite.postQuantumOutputBytes + composite.traditionalPublicBytes
            encapsulation.sharedSecret.size shouldBe algorithm.secretBytes
            crypto.kems.decapsulate(
                recipient = recipient.privateKey,
                encapsulated = encapsulation.encapsulated,
                algorithm = algorithm,
            ) shouldBe encapsulation.sharedSecret
        }
    }

    test("a changed byte in either part of the encapsulation changes the secret or fails") {
        supported()?.let { (algorithm, recipient) ->
            val composite = checkNotNull(Composite.of(algorithm))
            val encapsulation = crypto.kems.encapsulate(recipient.publicKey)
            val bytes = encapsulation.encapsulated.toByteArray()
            listOf(0, composite.postQuantumOutputBytes - 1, composite.postQuantumOutputBytes + 1, bytes.size - 1)
                .forEach { index ->
                    val tampered = bytes.copyOf().also { copy -> copy[index] = (copy[index] + 1).toByte() }
                    val opened = crypto.kems.decapsulate(
                        recipient = recipient.privateKey,
                        encapsulated = ByteString(tampered),
                        algorithm = algorithm,
                    )
                    opened shouldNotBe encapsulation.sharedSecret
                }
        }
    }

    test("an encapsulation of the wrong size is refused") {
        supported()?.let { (algorithm, recipient) ->
            val encapsulation = crypto.kems.encapsulate(recipient.publicKey)
            val bytes = encapsulation.encapsulated.toByteArray()
            listOf(bytes.copyOf(bytes.size - 1), bytes + byteArrayOf(0), ByteArray(0)).forEach { candidate ->
                crypto.kems.decapsulate(
                    recipient = recipient.privateKey,
                    encapsulated = ByteString(candidate),
                    algorithm = algorithm,
                ) shouldBe null
            }
        }
    }

    test("a composite ML-KEM key without its public key cannot decapsulate") {
        supported()?.let { (algorithm, recipient) ->
            val encapsulation = crypto.kems.encapsulate(recipient.publicKey)
            val bare = crypto.keys.encodePrivate(recipient.privateKey).use { encoding ->
                val stripped = encoding.reveal { bytes -> withoutPublicKey(ByteString(bytes)) }
                SecretBytes.adopt(stripped.toByteArray()).use { secret ->
                    checkNotNull(crypto.keys.decodePrivate(secret).getOrNull())
                }
            }
            shouldThrow<IllegalArgumentException> {
                crypto.kems.decapsulate(
                    recipient = bare,
                    encapsulated = encapsulation.encapsulated,
                    algorithm = algorithm,
                )
            }
        }
    }

    test("HPKE seals and opens to a composite ML-KEM recipient") {
        supported()?.let { (algorithm, recipient) ->
            val suite = HpkeSuite(algorithm, KdfAlgorithm.HkdfSha384, AeadAlgorithm.Aes256Gcm)
            val sealed = crypto.hpke.seal(suite = suite, recipient = recipient.publicKey, plaintext = utf8(MESSAGE))
            crypto.hpke.open(suite = suite, recipient = recipient.privateKey, sealed = sealed) shouldBe utf8(MESSAGE)
        }
    }
})

private fun withoutPublicKey(pkcs8: ByteString): ByteString {
    val decoded = Der.decodeOrNull(pkcs8) {
        readSequence {
            readInteger()
            val algorithm = readElement(Tag.Sequence)
            val octets = readOctetString()
            val _ = readRemaining()
            algorithm to octets
        }
    }
    val (algorithm, octets) = checkNotNull(decoded)
    return Der.encode {
        sequence {
            integer(0L)
            raw(algorithm.encoded)
            octetString(octets)
        }
    }
}

private suspend fun supported(): Pair<KemAlgorithm, KeyPair>? {
    val algorithm = KemAlgorithm.MlKem1024P384
    if (!crypto.capabilities.supports(algorithm)) return null
    return algorithm to crypto.keys.generate(checkNotNull(Composite.of(algorithm)).type)
}
