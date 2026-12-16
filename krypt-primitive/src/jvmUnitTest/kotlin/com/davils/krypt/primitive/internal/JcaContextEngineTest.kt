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

import com.davils.krypt.core.Environment
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import kotlinx.io.bytestring.encodeToByteString
import java.security.SecureRandom
import java.security.Signature

private val DATA: ByteArray = "data".encodeToByteString().toByteArray()
private val CONTEXT: ByteArray = byteArrayOf(1, 2)

class JcaContextEngineTest : FunSpec({
    val jca = JcaInstances(null)
    val engine = JcaContextEngine(jca = jca, random = SecureRandom())
    val backend = JcaBackend(Environment.Default)

    test("the providers of the JDK take no ML-DSA context, so signing and verifying with one are refused") {
        engine.supportsContext(SignatureAlgorithm.Ed25519) shouldBe false
        engine.supportsContext(SignatureAlgorithm.MlDsa87) shouldBe false
        val pair = backend.generate(KeyType.MlDsa87)
        val signature = backend.sign(algorithm = SignatureAlgorithm.MlDsa87, key = pair.privateKey, data = DATA)
        shouldThrow<UnsupportedAlgorithmException> {
            engine.signWithContext(
                algorithm = SignatureAlgorithm.MlDsa87,
                key = pair.privateKey,
                data = DATA,
                context = CONTEXT,
            )
        }
        shouldThrow<UnsupportedAlgorithmException> {
            engine.verifyWithContext(
                algorithm = SignatureAlgorithm.MlDsa87,
                key = pair.publicKey,
                data = DATA,
                signature = signature,
                context = CONTEXT,
            )
        }
    }

    test("a provider without the context specification of BouncyCastle offers none") {
        JcaContexts.specificationOf(Signature.getInstance("SHA256withECDSA"), CONTEXT) shouldBe null
        JcaContexts.specificationOf(Signature.getInstance("ML-DSA-87"), CONTEXT) shouldBe null
    }

    test("composites have no key factory and no KEM of their own in JCA") {
        listOf(KeyFamily.CompositeMlDsa, KeyFamily.CompositeMlKem).forEach { family ->
            shouldThrow<UnsupportedAlgorithmException> { JcaNames.keyFactory(family) }
        }
        jca.probe(KemAlgorithm.MlKem768X25519) shouldBe false
        jca.probe(KemAlgorithm.MlKem1024P384) shouldBe false
    }

    test("SLH-DSA is asked of a provider by the names of FIPS 205, which the JDK does not know") {
        JcaNames.keyFactory(KeyFamily.SlhDsa) shouldBe "SLH-DSA"
        jca.probe(SignatureAlgorithm.SlhDsaSha2Small128) shouldBe false
    }
})
