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

import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.fixture.crypto
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

private val SILENT: Set<KeyFamily> = setOf(KeyFamily.X25519, KeyFamily.X448, KeyFamily.MlKem, KeyFamily.CompositeMlKem)

class DefaultSignaturesTest : FunSpec({
    test("every signing key type has a default of its own family and no other key type signs") {
        KeyType.entries.forEach { type ->
            val family = type.family
            if (family in SILENT) {
                shouldThrow<IllegalArgumentException> {
                    crypto.signatures.defaultFor(family = family, curve = type.curve, bits = type.bits)
                }
                return@forEach
            }
            val algorithm = crypto.signatures.defaultFor(family = family, curve = type.curve, bits = type.bits)
            algorithm.family shouldBe family
        }
    }

    test("an EC key without a named curve signs with ECDSA over SHA-256") {
        crypto.signatures.defaultFor(
            family = KeyFamily.Ec,
            curve = null,
            bits = 0,
        ) shouldBe SignatureAlgorithm.EcdsaSha256
    }
})
