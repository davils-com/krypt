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

package com.davils.krypt.ocsp

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.ocsp.fixture.Authority
import com.davils.krypt.ocsp.fixture.LEAF
import com.davils.krypt.ocsp.fixture.Scenario
import com.davils.krypt.ocsp.fixture.crypto
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

private val COMPOSITE: SignatureAlgorithm = SignatureAlgorithm.MlDsa87EcdsaP384Sha512

private suspend fun pureScenario(): Scenario {
    val root = Authority.root(type = KeyType.MlDsa87)
    return Scenario(root, root.issue(name = LEAF, type = KeyType.MlDsa87EcdsaP384).certificate)
}

class PostQuantumTest : FunSpec({
    test("an authority of ML-DSA-87 answers for a certificate of a composite key and the answer verifies") {
        val scenario = pureScenario()
        val encoded = scenario.authority.responder().respond(scenario.request().encoded)
        val basic = checkNotNull(scenario.decoded(encoded).basic)
        basic.signatureAlgorithm shouldBe SignatureAlgorithm.MlDsa87
        scenario.verify(encoded).getOrNull()?.status shouldBe CertificateStatus.Good
    }

    test("a delegated responder of ML-DSA-87 sends its certificate within the default limits") {
        val scenario = pureScenario()
        val delegate = scenario.authority.delegate(type = KeyType.MlDsa87)
        val responder = scenario.authority.responder(signer = delegate.signer, certificate = delegate.certificate)
        val encoded = responder.respond(scenario.request().encoded)
        (encoded.size < OcspLimits.DEFAULT_MAXIMUM_BYTES) shouldBe true
        scenario.verify(encoded).getOrNull()?.status shouldBe CertificateStatus.Good
    }

    test("a delegated responder of a composite key answers where the platform takes an ML-DSA context") {
        if (crypto.capabilities.supports(COMPOSITE)) {
            val scenario = pureScenario()
            val delegate = scenario.authority.delegate(type = KeyType.MlDsa87EcdsaP384)
            val responder = scenario.authority.responder(signer = delegate.signer, certificate = delegate.certificate)
            val encoded = responder.respond(scenario.request().encoded)
            checkNotNull(scenario.decoded(encoded).basic).signatureAlgorithm shouldBe COMPOSITE
            scenario.verify(encoded).getOrNull()?.status shouldBe CertificateStatus.Good
        }
    }
})
