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

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.Verification
import com.davils.krypt.primitive.fixture.OpenSslKeys
import com.davils.krypt.primitive.fixture.OpenSslSignatures
import com.davils.krypt.primitive.fixture.crypto
import com.davils.krypt.primitive.fixture.hex
import com.davils.krypt.primitive.fixture.utf8
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

private const val TAMPERED: String = "krypt signs the same everywhere!"

class CrossBackendTest : FunSpec({
    val message = utf8(OpenSslSignatures.MESSAGE)
    val tampered = utf8(TAMPERED)

    test("signatures made by OpenSSL verify on every platform and fail on another message") {
        val ec = checkNotNull(crypto.keys.decodePublic(hex(OpenSslKeys.EC_SPKI)).getOrNull())
        val rsa = checkNotNull(crypto.keys.decodePublic(hex(OpenSslKeys.RSA_SPKI)).getOrNull())
        val cases = listOf(
            Triple(ec, SignatureAlgorithm.EcdsaSha256, OpenSslSignatures.ECDSA_P256_SHA256),
            Triple(rsa, SignatureAlgorithm.RsaPssSha256, OpenSslSignatures.RSA_PSS_SHA256),
            Triple(rsa, SignatureAlgorithm.RsaPkcs1Sha256, OpenSslSignatures.RSA_PKCS1_SHA256),
        )
        cases.forEach { (key, algorithm, signature) ->
            crypto.signatures.verify(
                key = key,
                data = message,
                signature = hex(signature),
                algorithm = algorithm,
            ) shouldBe Verification.Valid
            crypto.signatures.verify(
                key = key,
                data = tampered,
                signature = hex(signature),
                algorithm = algorithm,
            ) shouldBe Verification.Invalid
        }
    }

    test("an ML-DSA signature made by OpenSSL verifies where the platform has ML-DSA") {
        val available = listOf(SignatureAlgorithm.MlDsa44).filter { algorithm ->
            crypto.capabilities.supports(algorithm)
        }
        available.forEach { algorithm ->
            val key = checkNotNull(crypto.keys.decodePublic(hex(OpenSslSignatures.ML_DSA_44_SPKI)).getOrNull())
            val signature = hex(OpenSslSignatures.ML_DSA_44)
            crypto.signatures.verify(
                key = key,
                data = message,
                signature = signature,
                algorithm = algorithm,
            ) shouldBe Verification.Valid
            crypto.signatures.verify(
                key = key,
                data = tampered,
                signature = signature,
                algorithm = algorithm,
            ) shouldBe Verification.Invalid
        }
    }
})
