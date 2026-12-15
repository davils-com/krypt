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

package com.davils.krypt.spiffe.jwt

import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.jose.jws.JwsAlgorithm
import com.davils.krypt.spiffe.bundle.BundleSet
import com.davils.krypt.spiffe.fixture.AUDIENCE
import com.davils.krypt.spiffe.fixture.Minted
import com.davils.krypt.spiffe.fixture.codec
import com.davils.krypt.spiffe.fixture.crypto
import com.davils.krypt.spiffe.fixture.domain
import com.davils.krypt.spiffe.fixture.svidOf
import com.davils.krypt.spiffe.fixture.value
import com.davils.krypt.spiffe.fixture.workload
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import kotlin.time.Duration.Companion.minutes

private suspend fun signedAndValidated(type: KeyType, algorithm: JwsAlgorithm) {
    val minted = Minted.of(type = type, algorithm = algorithm)
    val svid = minted.signer.sign(subject = workload, audience = listOf(AUDIENCE), lifetime = 5.minutes)
    JwtSvidValidator(crypto, minted.bundles).svidOf(svid.token) shouldBe svid
    val encoded = codec.encode(minted.bundles.bundles.single())
    val travelled = BundleSet(listOf(codec.decode(domain, encoded).value()))
    JwtSvidValidator(crypto, travelled).svidOf(svid.token) shouldBe svid
}

class PostQuantumJwtSvidTest : FunSpec({
    test("a JWT-SVID of ML-DSA-87 validates with the AKP key of its bundle, also after the bundle travels as JSON") {
        signedAndValidated(type = KeyType.MlDsa87, algorithm = JwsAlgorithm.MlDsa87)
    }

    test("a JWT-SVID of composite ML-DSA validates where the platform takes an ML-DSA context") {
        if (crypto.capabilities.supports(SignatureAlgorithm.MlDsa87EcdsaP384Sha512)) {
            signedAndValidated(type = KeyType.MlDsa87EcdsaP384, algorithm = JwsAlgorithm.MlDsa87Es384)
        }
    }

    test("the default algorithms take ML-DSA and the composites of JOSE") {
        JwtSvidValidator.ALGORITHMS.containsAll(listOf(JwsAlgorithm.MlDsa87, JwsAlgorithm.MlDsa87Es384)) shouldBe true
    }
})
