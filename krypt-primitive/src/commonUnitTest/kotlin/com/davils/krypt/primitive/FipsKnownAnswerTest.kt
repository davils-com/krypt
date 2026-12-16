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

package com.davils.krypt.primitive

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.fixture.ML_DSA_44_MESSAGE
import com.davils.krypt.primitive.fixture.ML_DSA_44_PK
import com.davils.krypt.primitive.fixture.ML_DSA_44_SIGNATURE
import com.davils.krypt.primitive.fixture.ML_DSA_65_MESSAGE
import com.davils.krypt.primitive.fixture.ML_DSA_65_PK
import com.davils.krypt.primitive.fixture.ML_DSA_65_REFUSED_MESSAGE
import com.davils.krypt.primitive.fixture.ML_DSA_65_REFUSED_PK
import com.davils.krypt.primitive.fixture.ML_DSA_65_REFUSED_SIGNATURE
import com.davils.krypt.primitive.fixture.ML_DSA_65_SIGNATURE
import com.davils.krypt.primitive.fixture.ML_DSA_87_MESSAGE
import com.davils.krypt.primitive.fixture.ML_DSA_87_PK
import com.davils.krypt.primitive.fixture.ML_DSA_87_SIGNATURE
import com.davils.krypt.primitive.fixture.ML_KEM_768_MODIFIED_C
import com.davils.krypt.primitive.fixture.ML_KEM_768_MODIFIED_DK
import com.davils.krypt.primitive.fixture.ML_KEM_768_MODIFIED_K
import com.davils.krypt.primitive.fixture.ML_KEM_768_VALID_C
import com.davils.krypt.primitive.fixture.ML_KEM_768_VALID_DK
import com.davils.krypt.primitive.fixture.ML_KEM_768_VALID_K
import com.davils.krypt.primitive.fixture.SLH_DSA_SHA2_128S_REFUSED_MESSAGE
import com.davils.krypt.primitive.fixture.SLH_DSA_SHA2_128S_REFUSED_PK
import com.davils.krypt.primitive.fixture.SLH_DSA_SHA2_128S_REFUSED_SIGNATURE
import com.davils.krypt.primitive.fixture.SLH_DSA_SHA2_192S_MESSAGE
import com.davils.krypt.primitive.fixture.SLH_DSA_SHA2_192S_PK
import com.davils.krypt.primitive.fixture.SLH_DSA_SHA2_192S_SIGNATURE
import com.davils.krypt.primitive.fixture.SignatureVector
import com.davils.krypt.primitive.fixture.crypto
import com.davils.krypt.primitive.fixture.hex
import com.davils.krypt.primitive.fixture.hexOf
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe

private const val SIGNATURE_ARC: String = "0609608648016503040311"
private const val KEM_ARC: String = "0609608648016503040402"
private const val HEX_PER_BYTE: Int = 2
private const val SHORT_FORM: Int = 0x80
private const val ONE_OCTET: Int = 0x100
private const val OCTET_BITS: Int = 8
private const val WEB_CRYPTO: String = "WebCrypto"

private val SIGNATURES: List<SignatureVector> = listOf(
    SignatureVector(
        algorithm = SignatureAlgorithm.MlDsa44,
        arc = 0x11,
        publicKey = ML_DSA_44_PK,
        message = ML_DSA_44_MESSAGE,
        signature = ML_DSA_44_SIGNATURE,
        verification = Verification.Valid,
    ),
    SignatureVector(
        algorithm = SignatureAlgorithm.MlDsa65,
        arc = 0x12,
        publicKey = ML_DSA_65_PK,
        message = ML_DSA_65_MESSAGE,
        signature = ML_DSA_65_SIGNATURE,
        verification = Verification.Valid,
    ),
    SignatureVector(
        algorithm = SignatureAlgorithm.MlDsa87,
        arc = 0x13,
        publicKey = ML_DSA_87_PK,
        message = ML_DSA_87_MESSAGE,
        signature = ML_DSA_87_SIGNATURE,
        verification = Verification.Valid,
    ),
    SignatureVector(
        algorithm = SignatureAlgorithm.MlDsa65,
        arc = 0x12,
        publicKey = ML_DSA_65_REFUSED_PK,
        message = ML_DSA_65_REFUSED_MESSAGE,
        signature = ML_DSA_65_REFUSED_SIGNATURE,
        verification = Verification.Invalid,
    ),
    SignatureVector(
        algorithm = SignatureAlgorithm.SlhDsaSha2Small192,
        arc = 0x16,
        publicKey = SLH_DSA_SHA2_192S_PK,
        message = SLH_DSA_SHA2_192S_MESSAGE,
        signature = SLH_DSA_SHA2_192S_SIGNATURE,
        verification = Verification.Valid,
    ),
    SignatureVector(
        algorithm = SignatureAlgorithm.SlhDsaSha2Small128,
        arc = 0x14,
        publicKey = SLH_DSA_SHA2_128S_REFUSED_PK,
        message = SLH_DSA_SHA2_128S_REFUSED_MESSAGE,
        signature = SLH_DSA_SHA2_128S_REFUSED_SIGNATURE,
        verification = Verification.Invalid,
    ),
)

private fun octets(value: Int): String = value.toString(radix = 16).padStart(length = HEX_PER_BYTE, padChar = '0')

private fun lengthOf(content: String): String {
    val size = content.length / HEX_PER_BYTE
    val isShort = size < SHORT_FORM
    val isOneOctet = size < ONE_OCTET
    val long = "81" + octets(size)
    val longer = "82" + octets(size shr OCTET_BITS) + octets(size and ONE_OCTET - 1)
    return octets(size).takeIf { isShort } ?: long.takeIf { isOneOctet } ?: longer
}

private fun tlv(tag: String, content: String): String = tag + lengthOf(content) + content

private fun algorithmOf(arc: String, last: Int): String = tlv(tag = "30", content = arc.dropLast(2) + octets(last))

private fun spkiOf(vector: SignatureVector): String = tlv(
    tag = "30",
    content = algorithmOf(arc = SIGNATURE_ARC, last = vector.arc) + tlv(tag = "03", content = "00" + vector.publicKey),
)

private fun expandedKeyOf(decapsulationKey: String): SecretBytes {
    val privateKey = tlv(tag = "04", content = tlv(tag = "04", content = decapsulationKey))
    val body = "020100" + algorithmOf(arc = KEM_ARC, last = 2) + privateKey
    return SecretBytes.copyOf(hex(tlv(tag = "30", content = body)))
}

private suspend fun verified(vector: SignatureVector): Verification {
    val decoded = crypto.keys.decodePublic(hex(spkiOf(vector)))
    val key = decoded.getOrNull().shouldNotBeNull()
    return crypto.signatures.verify(
        key = key,
        data = hex(vector.message),
        signature = hex(vector.signature),
        algorithm = vector.algorithm,
    )
}

private suspend fun decapsulated(decapsulationKey: String, ciphertext: String): String? {
    val decoded = crypto.keys.decodePrivate(expandedKeyOf(decapsulationKey))
    val secret = crypto.kems.decapsulate(
        recipient = decoded.getOrNull().shouldNotBeNull(),
        encapsulated = hex(ciphertext),
        algorithm = KemAlgorithm.MlKem768,
    )
    return secret?.let { found -> hexOf(found) }
}

private suspend fun decapsulates(decapsulationKey: String, ciphertext: String, secret: String) {
    val isSeedOnly = crypto.backend.name == WEB_CRYPTO
    val expected = secret.takeUnless { isSeedOnly }
    decapsulated(decapsulationKey = decapsulationKey, ciphertext = ciphertext) shouldBe expected
}

class FipsKnownAnswerTest : FunSpec({
    test("ML-DSA and SLH-DSA verify the signatures of NIST ACVP and refuse the ones it modified") {
        SIGNATURES.filter { vector -> crypto.capabilities.supports(vector.algorithm) }.forEach { vector ->
            verified(vector) shouldBe vector.verification
        }
    }

    test("ML-KEM-768 decapsulates NIST ACVP, a modified ciphertext to its rejection; WebCrypto takes seeds only") {
        if (crypto.capabilities.supports(KemAlgorithm.MlKem768)) {
            decapsulates(
                decapsulationKey = ML_KEM_768_VALID_DK,
                ciphertext = ML_KEM_768_VALID_C,
                secret = ML_KEM_768_VALID_K,
            )
            decapsulates(
                decapsulationKey = ML_KEM_768_MODIFIED_DK,
                ciphertext = ML_KEM_768_MODIFIED_C,
                secret = ML_KEM_768_MODIFIED_K,
            )
        }
    }
})
