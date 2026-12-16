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

import com.davils.krypt.core.environment
import com.davils.krypt.core.policy.CryptoPolicy
import com.davils.krypt.primitive.key.fromJca
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import java.security.KeyPair
import java.security.KeyPairGenerator

private const val WEAK_BITS: Int = 1_024
private const val COMMON_BITS: Int = 2_048

private fun rsa(bits: Int): KeyPair {
    val generator = KeyPairGenerator.getInstance("RSA")
    generator.initialize(bits)
    return generator.generateKeyPair()
}

class JcaKeyPolicyTest : FunSpec({
    test("a key of the JCA below the hard floor is refused under every profile") {
        val weak = rsa(WEAK_BITS)
        val profiles = listOf(CryptoPolicy.Modern, CryptoPolicy.Compatible, CryptoPolicy.Cnsa2, CryptoPolicy.Fips)
        profiles.forEach { profile ->
            val crypto = Crypto(environment { policy = profile })
            shouldThrow<PolicyViolationException> {
                crypto.keys.fromJca(publicKey = weak.public, privateKey = weak.private)
            }
        }
    }

    test("a key of the JCA is checked against the policy of the crypto object it is wrapped for") {
        val common = rsa(COMMON_BITS)
        val cnsa = Crypto(environment { policy = CryptoPolicy.Cnsa2 })
        shouldThrow<PolicyViolationException> {
            cnsa.keys.fromJca(publicKey = common.public, privateKey = common.private)
        }
        val compatible = Crypto(environment { policy = CryptoPolicy.Compatible })
        val pair = compatible.keys.fromJca(publicKey = common.public, privateKey = common.private)
        pair.publicKey.bits shouldBe COMMON_BITS
        pair.privateKey.isDestroyed shouldBe false
    }
})
