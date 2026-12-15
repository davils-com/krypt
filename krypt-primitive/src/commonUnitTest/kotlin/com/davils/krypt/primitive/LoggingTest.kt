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

import com.davils.kore.kheck.LogLevel
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.core.environment
import com.davils.krypt.core.policy.CryptoPolicy
import com.davils.krypt.core.policy.cryptoPolicy
import com.davils.krypt.primitive.fixture.hex
import com.davils.krypt.primitive.fixture.secret
import com.davils.krypt.primitive.fixture.utf8
import com.davils.krypt.primitive.key.SecretKey
import com.davils.krypt.testing.RecordingLogger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.collections.shouldBeOneOf
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

private const val KEY: String = "5ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2e75ec2"
private const val NONCE: String = "cafebabefacedbaddecaf888"
private const val PLAINTEXT: String = "the plaintext krypt must never log"
private const val CHOSEN: String = "krypt runs its primitives on a backend of the platform"
private const val UNAVAILABLE: String = "An algorithm is not available on this platform"
private const val REFUSED: String = "The crypto policy refused an operation"
private const val STRONG_RSA_BITS: Int = 3_072
private const val ALGORITHM_KEY: String = "krypt.algorithm"

class LoggingTest : FunSpec({
    test("a crypto object reports its backend once") {
        val logger = RecordingLogger()
        Crypto(environment { this.logger = logger })
        val record = logger.of(CHOSEN).single()
        record.level shouldBe LogLevel.Info
        record.logger shouldBe "krypt.primitive"
        record.text("krypt.backend") shouldBeOneOf listOf("JCA", "WebCrypto", "OpenSSL")
    }

    test("every algorithm the platform lacks is reported once") {
        val logger = RecordingLogger()
        val logged = Crypto(environment { this.logger = logger })
        val missing = SignatureAlgorithm.entries.filterNot { algorithm -> logged.capabilities.supports(algorithm) }
        val reported = logger.of(UNAVAILABLE).map { record -> record.text(ALGORITHM_KEY) }
        reported shouldBe missing.map { algorithm -> algorithm.algorithmName }
    }

    test("a missing post-quantum algorithm is a warning with its hint, and the readiness names what runs") {
        val logger = RecordingLogger()
        val logged = Crypto(environment { this.logger = logger })
        val readiness = logged.capabilities.postQuantum()
        val defaults = logged.environment.policy.defaults
        readiness.isDefaultSignatureAvailable shouldBe logged.capabilities.supports(defaults.signature)
        readiness.isDefaultKemAvailable shouldBe logged.capabilities.supports(defaults.kem)
        readiness.signatures.forEach { algorithm -> algorithm.isPostQuantum shouldBe true }
        readiness.kems shouldContain KemAlgorithm.MlKem1024
        val warnings = logger.of(UNAVAILABLE).filter { record -> record.level == LogLevel.Warn }
        val missing = SignatureAlgorithm.entries.filter { algorithm ->
            algorithm.isPostQuantum && algorithm !in readiness.signatures
        }
        val warned = warnings.map { record -> record.text(ALGORITHM_KEY) }
        warned.containsAll(missing.map { algorithm -> algorithm.algorithmName }) shouldBe true
        warnings.forEach { record -> record.text("krypt.post_quantum") shouldBe "true" }
        readiness shouldBe logged.capabilities.postQuantum()
        readiness.toString() shouldContain "isReady=${readiness.isReady}"
    }

    test("a refused classical algorithm is reported with a hint") {
        val logger = RecordingLogger()
        val refusing = Crypto(
            environment {
                this.logger = logger
                policy = CryptoPolicy.Cnsa2
            },
        )
        val pair = Crypto().keys.generate(KeyType.Ed25519)
        shouldThrow<PolicyViolationException> {
            refusing.signatures.sign(
                key = pair.privateKey,
                data = utf8(PLAINTEXT),
                algorithm = SignatureAlgorithm.Ed25519,
            )
        }
        val record = logger.of(REFUSED).first()
        record.text(ALGORITHM_KEY) shouldBe SignatureAlgorithm.Ed25519.algorithmName
        record.text("krypt.hint") shouldContain "Compatible"
    }

    test("a refused algorithm is reported with its use") {
        val logger = RecordingLogger()
        val refusing = Crypto(
            environment {
                this.logger = logger
                policy = cryptoPolicy { forbid(DigestAlgorithm.Sha512) }
            },
        )
        shouldThrow<PolicyViolationException> { refusing.digests.digest(utf8(PLAINTEXT), DigestAlgorithm.Sha512) }
        val record = logger.of(REFUSED).single()
        record.level shouldBe LogLevel.Warn
        record.text(ALGORITHM_KEY) shouldBe DigestAlgorithm.Sha512.algorithmName
        record.text("krypt.use") shouldBe "Protect"
    }

    test("a refused key is reported by its family and size") {
        val logger = RecordingLogger()
        val refusing = Crypto(
            environment {
                this.logger = logger
                policy = cryptoPolicy { minimumRsaBits = STRONG_RSA_BITS }
            },
        )
        shouldThrow<PolicyViolationException> { refusing.keys.generate(KeyType.Rsa2048) }
        val record = logger.of(REFUSED).single()
        record.text(ALGORITHM_KEY) shouldBe "a Rsa key of 2048 bits"
    }

    test("neither the key nor the plaintext reaches the log") {
        val logger = RecordingLogger()
        val logged = Crypto(environment { this.logger = logger })
        val key = SecretKey.adopt(secret(KEY))
        logged.aead.encrypt(
            key = key,
            nonce = hex(NONCE),
            plaintext = utf8(PLAINTEXT),
            associatedData = utf8(PLAINTEXT),
            algorithm = AeadAlgorithm.Aes256Gcm,
        )
        val refusing = Crypto(
            environment {
                this.logger = logger
                policy = cryptoPolicy {
                    forbid(AeadAlgorithm.Aes256Gcm)
                    defaults { aead = AeadAlgorithm.ChaCha20Poly1305 }
                }
            },
        )
        shouldThrow<PolicyViolationException> {
            refusing.aead.encrypt(
                key = SecretKey.adopt(secret(KEY)),
                nonce = hex(NONCE),
                plaintext = utf8(PLAINTEXT),
                associatedData = utf8(PLAINTEXT),
                algorithm = AeadAlgorithm.Aes256Gcm,
            )
        }
        logger.of(REFUSED).size shouldBe 1
        logger.reveals(KEY).shouldBeFalse()
        logger.reveals(PLAINTEXT).shouldBeFalse()
    }
})
