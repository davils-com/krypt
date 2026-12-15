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

import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.Crypto
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

class OpenSslCompositeTest : FunSpec({
    val crypto = Crypto()

    test("OpenSSL takes an ML-DSA context, so it runs every composite ML-DSA") {
        val composites = SignatureAlgorithm.entries.filter { algorithm -> algorithm.family == KeyFamily.CompositeMlDsa }
        composites.forEach { algorithm -> crypto.capabilities.supports(algorithm) shouldBe true }
    }

    test("OpenSSL runs both composite ML-KEMs") {
        crypto.capabilities.supports(KemAlgorithm.MlKem1024P384) shouldBe true
        crypto.capabilities.supports(KemAlgorithm.MlKem768X25519) shouldBe true
    }
})
