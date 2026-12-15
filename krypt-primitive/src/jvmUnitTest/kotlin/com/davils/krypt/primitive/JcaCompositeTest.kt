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

import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.io.bytestring.encodeToByteString

class JcaCompositeTest : FunSpec({
    val crypto = Crypto()

    test("the providers of the JDK sign ML-DSA only with an empty context, so composite ML-DSA is refused") {
        crypto.capabilities.supports(SignatureAlgorithm.MlDsa87) shouldBe true
        crypto.capabilities.supports(SignatureAlgorithm.MlDsa87EcdsaP384Sha512) shouldBe false
        val pair = crypto.keys.generate(KeyType.MlDsa87EcdsaP384)
        val failure = shouldThrow<UnsupportedAlgorithmException> {
            crypto.signatures.sign(key = pair.privateKey, data = "data".encodeToByteString())
        }
        failure.algorithmName shouldBe "MLDSA87-ECDSA-P384-SHA512"
        failure.hint.shouldNotBeNull() shouldContain "context"
        failure.message shouldContain "provider(...)"
    }

    test("the JDK runs both composite ML-KEMs") {
        crypto.capabilities.supports(KemAlgorithm.MlKem1024P384) shouldBe true
        crypto.capabilities.supports(KemAlgorithm.MlKem768X25519) shouldBe true
    }
})
