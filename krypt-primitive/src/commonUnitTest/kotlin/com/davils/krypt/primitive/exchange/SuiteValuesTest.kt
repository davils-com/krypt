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

import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.primitive.fixture.crypto
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain
import kotlinx.io.bytestring.ByteString

private const val LENGTH: Int = 32

class SuiteValuesTest : FunSpec({
    test("an HPKE suite equals another only with the same KEM, KDF and AEAD") {
        val suite = HpkeSuite(kem = KemAlgorithm.MlKem1024P384, kdf = KdfAlgorithm.HkdfSha384, aead = null)
        suite shouldBe HpkeSuite(kem = KemAlgorithm.MlKem1024P384, kdf = KdfAlgorithm.HkdfSha384, aead = null)
        suite shouldNotBe HpkeSuite(kem = KemAlgorithm.MlKem1024, kdf = KdfAlgorithm.HkdfSha384, aead = null)
        suite shouldNotBe HpkeSuite(kem = KemAlgorithm.MlKem1024P384, kdf = KdfAlgorithm.HkdfSha512, aead = null)
        suite shouldNotBe HpkeSuite(
            kem = KemAlgorithm.MlKem1024P384,
            kdf = KdfAlgorithm.HkdfSha384,
            aead = AeadAlgorithm.Aes256Gcm,
        )
        suite.equals(KemAlgorithm.MlKem1024P384) shouldBe false
        suite.toString() shouldContain "export only"
    }

    test("HKDF derives with the KDF of the policy when none is named") {
        val input = SecretBytes.adopt(ByteArray(LENGTH) { 7 })
        val implicit = crypto.derivations.hkdf(
            inputKey = input,
            salt = ByteString(),
            info = ByteString(),
            length = LENGTH,
        )
        val explicit = crypto.derivations.hkdf(
            inputKey = input,
            salt = ByteString(),
            info = ByteString(),
            length = LENGTH,
            algorithm = KdfAlgorithm.HkdfSha384,
        )
        implicit shouldBe explicit
    }

    test("HKDF extracts with the KDF of the policy when none is named") {
        val input = SecretBytes.adopt(ByteArray(LENGTH) { 7 })
        val implicit = crypto.derivations.extract(salt = ByteString(), inputKey = input)
        val explicit = crypto.derivations.extract(
            salt = ByteString(),
            inputKey = input,
            algorithm = KdfAlgorithm.HkdfSha384,
        )
        implicit shouldBe explicit
    }
})
