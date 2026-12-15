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

package com.davils.krypt.acme

import com.davils.krypt.acme.account.AccountKey
import com.davils.krypt.acme.fixture.accountKey
import com.davils.krypt.acme.fixture.clientOf
import com.davils.krypt.acme.fixture.crypto
import com.davils.krypt.acme.fixture.problem
import com.davils.krypt.acme.fixture.value
import com.davils.krypt.acme.order.ChallengeType
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.jose.jws.JwsAlgorithm
import com.davils.krypt.testing.acme.FakeAcmeServer
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldStartWith

private const val HOST: String = "pq.example.com"

class PostQuantumAccountTest : FunSpec({
    test("an account of ML-DSA-87 orders, authorizes and rolls over to ML-DSA-65") {
        val client = clientOf(FakeAcmeServer(crypto = crypto))
        val key = accountKey(KeyType.MlDsa87)
        key.algorithm shouldBe JwsAlgorithm.MlDsa87
        val account = client.newAccount(key = key, isTermsOfServiceAgreed = true).value()
        account.isCreated shouldBe true
        client.findAccount(key).value().url shouldBe account.url
        val session = client.session(key = key, accountUrl = account.url)
        val order = session.newOrder(listOf(AcmeIdentifier.dns(HOST))).value()
        val authorization = session.authorization(order.authorizations.single()).value()
        val http = authorization.challenge(ChallengeType.Http01).shouldNotBeNull()
        session.keyAuthorization(http) shouldStartWith http.token.orEmpty()
        session.respond(http).value().status shouldBe AcmeStatus.Valid
        val newKey = accountKey(KeyType.MlDsa65)
        val rolled = session.changeKey(newKey).value()
        client.findAccount(key).problem() shouldBe AcmeProblemType.AccountDoesNotExist
        rolled.account().value().url shouldBe account.url
    }

    test("a composite account key signs where the platform takes an ML-DSA context") {
        if (crypto.capabilities.supports(SignatureAlgorithm.MlDsa87EcdsaP384Sha512)) {
            val client = clientOf(FakeAcmeServer(crypto = crypto))
            val key = accountKey(KeyType.MlDsa87EcdsaP384)
            key.algorithm shouldBe JwsAlgorithm.MlDsa87Es384
            client.newAccount(key = key, isTermsOfServiceAgreed = true).value().isCreated shouldBe true
        }
    }

    test("an account key signs only with the algorithm of its parameter set") {
        val pair = crypto.keys.generate(KeyType.MlDsa44)
        AccountKey.defaultAlgorithm(pair.privateKey) shouldBe JwsAlgorithm.MlDsa44
        shouldThrow<IllegalArgumentException> { AccountKey(pair.privateKey, algorithm = JwsAlgorithm.MlDsa87) }
        shouldThrow<IllegalArgumentException> { AccountKey(pair.privateKey, algorithm = JwsAlgorithm.ES256) }
        val unnamed = crypto.keys.generate(KeyType.MlDsa65Ed25519)
        shouldThrow<IllegalArgumentException> { AccountKey.defaultAlgorithm(unnamed.privateKey) }
    }
})
