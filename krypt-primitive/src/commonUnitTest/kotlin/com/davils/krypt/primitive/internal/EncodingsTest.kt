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

import com.davils.kore.core.outcome.Outcome
import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.asn1.Der
import com.davils.krypt.asn1.DerInteger
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.primitive.fixture.crypto
import com.davils.krypt.primitive.key.KeyFailure
import com.davils.krypt.primitive.key.PrivateKey
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeUnique
import io.kotest.matchers.shouldBe
import kotlinx.io.bytestring.ByteString

private const val FIELD_BYTES: Int = 4
private const val TWO: Byte = 2
private const val WIDE: Long = 0x1_0000_0000L
private const val X25519_BYTES: Int = 32
private const val FILL: Byte = 9

private fun pairOf(r: Long, s: Long): ByteArray {
    val encoded = Der.encode {
        sequence {
            integer(r)
            integer(s)
        }
    }
    return encoded.toByteArray()
}

class EncodingsTest : FunSpec({
    test("an ECDSA signature converts between its DER and raw forms and refuses what does not fit") {
        val raw = byteArrayOf(0, 0, 0, 1, 0, 0, 0, TWO)
        val der = EcdsaSignatures.derOf(raw)
        EcdsaSignatures.rawOf(der = der, fieldBytes = FIELD_BYTES).contentEquals(raw) shouldBe true
        listOf(
            byteArrayOf(1, TWO),
            pairOf(r = -1L, s = 1L),
            pairOf(r = 1L, s = -1L),
            pairOf(r = WIDE, s = 1L),
            pairOf(r = 1L, s = WIDE),
        ).forEach { candidate -> EcdsaSignatures.rawOf(der = candidate, fieldBytes = FIELD_BYTES) shouldBe null }
    }

    test("every KEM has its own HPKE identifier") {
        KemAlgorithm.entries.map { algorithm -> Dhkem.kemId(algorithm) }.shouldBeUnique()
    }

    test("only a Proc-Type header that names encryption marks a legacy encrypted PEM key") {
        PemKeys.isLegacyEncrypted(listOf("Proc-Type" to "4,ENCRYPTED")) shouldBe true
        PemKeys.isLegacyEncrypted(listOf("proc-type" to "4,ENCRYPTED")) shouldBe true
        PemKeys.isLegacyEncrypted(listOf("Proc-Type" to "4,MIC-ONLY")) shouldBe false
        PemKeys.isLegacyEncrypted(listOf("DEK-Info" to "ENCRYPTED")) shouldBe false
    }

    test("an RSA modulus of zero has no bits") {
        RsaParameters.bitLength(DerInteger.of(0L)) shouldBe 0
    }

    test("an X25519 recipient key without its public key cannot decapsulate DHKEM") {
        val algorithm = Der.encode { sequence { objectIdentifier(Oids.X25519) } }
        val secret = Der.encode { octetString(ByteString(ByteArray(X25519_BYTES) { FILL })) }
        val pkcs8 = KeyCodec.pkcs8Of(algorithm = algorithm, privateKey = secret)
        val recipient = SecretBytes.adopt(pkcs8.toByteArray()).use { encoded ->
            checkNotNull(PrivateKey.decode(encoded).getOrNull())
        }
        val ephemeral = crypto.keys.generate(KeyType.X25519)
        shouldThrow<IllegalStateException> {
            Dhkem(crypto, KemAlgorithm.DhkemX25519).decapsulate(
                recipient = recipient,
                encapsulated = ephemeral.publicKey.raw,
                sender = null,
            )
        }
    }

    test("a private PEM text that is no PEM is malformed") {
        crypto.keys.decodePrivatePem("-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----") shouldBe
            Outcome.Failure(KeyFailure.Malformed)
    }
})
