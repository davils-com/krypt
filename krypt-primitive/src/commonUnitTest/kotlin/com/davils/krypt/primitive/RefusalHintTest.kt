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

import com.davils.krypt.core.algorithm.AsymmetricEncryptionAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyAgreementAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.environment
import com.davils.krypt.core.policy.cryptoPolicy
import com.davils.krypt.primitive.fixture.utf8
import com.davils.krypt.testing.RecordingLogger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

private const val REFUSED: String = "The crypto policy refused an operation"
private const val HINT_KEY: String = "krypt.hint"
private const val REFUSALS: Int = 3

class RefusalHintTest : FunSpec({
    val logger = RecordingLogger()
    val refusing = Crypto(
        environment {
            this.logger = logger
            policy = cryptoPolicy {
                forbid(KeyAgreementAlgorithm.X25519)
                forbid(AsymmetricEncryptionAlgorithm.RsaOaepSha256)
                forbid(KemAlgorithm.MlKem1024)
            }
        },
    )
    val generator = Crypto()

    test("a refused classical key agreement or encryption names the profiles, a refused post-quantum KEM does not") {
        val agreement = generator.keys.generate(KeyType.X25519)
        shouldThrow<PolicyViolationException> { refusing.agreements.agree(agreement.privateKey, agreement.publicKey) }
        val rsa = generator.keys.generate(KeyType.Rsa3072)
        shouldThrow<PolicyViolationException> {
            refusing.encryptions.encrypt(
                publicKey = rsa.publicKey,
                plaintext = utf8("secret"),
                algorithm = AsymmetricEncryptionAlgorithm.RsaOaepSha256,
            )
        }
        val kem = generator.keys.generate(KeyType.MlKem1024)
        shouldThrow<PolicyViolationException> {
            refusing.kems.encapsulate(recipient = kem.publicKey, algorithm = KemAlgorithm.MlKem1024)
        }
        val records = logger.of(REFUSED)
        records.size shouldBe REFUSALS
        records[0].text(HINT_KEY).orEmpty() shouldContain "Compatible"
        records[1].text(HINT_KEY).orEmpty() shouldContain "Compatible"
        records[2].text(HINT_KEY) shouldBe null
    }
})
