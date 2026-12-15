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

package com.davils.krypt.jose.jws

import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.core.policy.CryptoPolicy
import com.davils.krypt.jose.JoseFailure
import com.davils.krypt.jose.JoseKey
import com.davils.krypt.jose.fixture.base64
import com.davils.krypt.jose.fixture.crypto
import com.davils.krypt.jose.fixture.failure
import com.davils.krypt.jose.fixture.utf8
import com.davils.krypt.jose.fixture.value
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.key.KeyPair
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe

private const val PAYLOAD: String = "post-quantum payload"

private val jws: Jws = Jws(crypto)

private val PAIRS: Map<JwsAlgorithm, KeyType> = mapOf(
    JwsAlgorithm.MlDsa44 to KeyType.MlDsa44,
    JwsAlgorithm.MlDsa65 to KeyType.MlDsa65,
    JwsAlgorithm.MlDsa87 to KeyType.MlDsa87,
    JwsAlgorithm.MlDsa44Es256 to KeyType.MlDsa44EcdsaP256,
    JwsAlgorithm.MlDsa65Es256 to KeyType.MlDsa65EcdsaP256,
    JwsAlgorithm.MlDsa65Es384 to KeyType.MlDsa65EcdsaP384,
    JwsAlgorithm.MlDsa87Es384 to KeyType.MlDsa87EcdsaP384,
    JwsAlgorithm.MlDsa44Ed25519 to KeyType.MlDsa44Ed25519,
)

private fun signatureOf(algorithm: JwsAlgorithm): SignatureAlgorithm = algorithm.signatures.values.single()

private suspend fun signed(algorithm: JwsAlgorithm, pair: KeyPair): String =
    jws.sign(utf8(PAYLOAD), JwsSigner(JoseKey.Private(pair.privateKey), algorithm))

private fun publicOf(pair: KeyPair): List<JoseKey> = listOf(JoseKey.Public(pair.publicKey))

class PostQuantumJwsTest : FunSpec({
    test("every ML-DSA and composite algorithm signs and verifies where the platform has it") {
        val supported = PAIRS.filterKeys { algorithm -> crypto.capabilities.supports(signatureOf(algorithm)) }
        supported.forEach { (algorithm, type) ->
            val pair = crypto.keys.generate(type)
            val compact = signed(algorithm, pair)
            val verified = jws.verify(compact, publicOf(pair), setOf(algorithm)).value()
            verified.payload shouldBe utf8(PAYLOAD)
            val other = crypto.keys.generate(type)
            jws.verify(compact, publicOf(other), setOf(algorithm)).failure() shouldBe JoseFailure.BadSignature
            jws.verify(compact, publicOf(pair), setOf(JwsAlgorithm.ES384)).failure() shouldBe
                JoseFailure.AlgorithmNotAllowed
        }
    }

    test("a composite algorithm is refused with a hint where the platform has no ML-DSA context") {
        val refused = PAIRS.filterKeys { algorithm -> !crypto.capabilities.supports(signatureOf(algorithm)) }
        refused.forEach { (algorithm, type) ->
            val pair = crypto.keys.generate(type)
            val failure = shouldThrow<UnsupportedAlgorithmException> { signed(algorithm, pair) }
            failure.hint.shouldNotBeNull()
        }
    }

    test("an algorithm signs only with a key of exactly its parameter set and components") {
        val mlDsa44 = crypto.keys.generate(KeyType.MlDsa44)
        shouldThrow<IllegalArgumentException> { signed(JwsAlgorithm.MlDsa87, mlDsa44) }
        val composite = crypto.keys.generate(KeyType.MlDsa65EcdsaP384)
        shouldThrow<IllegalArgumentException> { signed(JwsAlgorithm.MlDsa65Es256, composite) }
        shouldThrow<IllegalArgumentException> { signed(JwsAlgorithm.MlDsa65, composite) }
        val p384 = crypto.keys.generate(KeyType.P384)
        shouldThrow<IllegalArgumentException> { signed(JwsAlgorithm.MlDsa87Es384, p384) }
    }

    test("a signature of ML-DSA does not verify as a composite and the reverse") {
        val pair = crypto.keys.generate(KeyType.MlDsa87)
        val compact = signed(JwsAlgorithm.MlDsa87, pair)
        val parts = compact.split('.')
        val relabelled = listOf(base64("""{"alg":"ML-DSA-87-ES384"}"""), parts[1], parts[2]).joinToString(".")
        jws.verify(relabelled, publicOf(pair), setOf(JwsAlgorithm.MlDsa87Es384)).failure() shouldBe
            JoseFailure.KeyNotFound
    }

    test("the recommended algorithm follows the defaults of the policy") {
        JwsAlgorithm.recommended(CryptoPolicy.Modern) shouldBe JwsAlgorithm.MlDsa87Es384
        JwsAlgorithm.recommended(CryptoPolicy.Cnsa2) shouldBe JwsAlgorithm.MlDsa87
        JwsAlgorithm.recommended(CryptoPolicy.Compatible) shouldBe JwsAlgorithm.Ed25519
        JwsAlgorithm.of("ML-DSA-87-ES384") shouldBe JwsAlgorithm.MlDsa87Es384
        JwsAlgorithm.of("ML-DSA-65-Ed25519") shouldBe null
    }
})
