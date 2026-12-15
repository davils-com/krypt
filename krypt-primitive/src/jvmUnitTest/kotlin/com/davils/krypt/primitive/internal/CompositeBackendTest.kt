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
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlinx.io.bytestring.encodeToByteString

private const val POST_QUANTUM: String = "post-quantum"

private val DATA: ByteArray = "the composite signs this".encodeToByteString().toByteArray()
private val OTHER: ByteArray = "the composite signs that".encodeToByteString().toByteArray()

private val SIGNATURES: List<SignatureAlgorithm> =
    SignatureAlgorithm.entries.filter { algorithm -> algorithm.family == KeyFamily.CompositeMlDsa }

private val jca: Backend = JcaBackend(Environment.Default)

private val bound: CompositeBackend = CompositeBackend(ContextBoundBackend(jca))

private val plain: CompositeBackend = CompositeBackend(jca)

class CompositeBackendTest : FunSpec({
    test("with an ML-DSA context every composite signs and verifies, bound to its data and its key") {
        SIGNATURES.shouldNotBeEmpty()
        SIGNATURES.forEach { algorithm ->
            val composite = checkNotNull(Composite.of(algorithm))
            bound.supports(algorithm) shouldBe true
            plain.supports(algorithm) shouldBe false
            val pair = bound.generate(composite.type)
            val other = bound.generate(composite.type)
            val signature = bound.sign(algorithm = algorithm, key = pair.privateKey, data = DATA)
            bound.verify(algorithm = algorithm, key = pair.publicKey, data = DATA, signature = signature) shouldBe true
            bound.verify(
                algorithm = algorithm,
                key = pair.publicKey,
                data = OTHER,
                signature = signature,
            ) shouldBe false
            bound.verify(
                algorithm = algorithm,
                key = other.publicKey,
                data = DATA,
                signature = signature,
            ) shouldBe false
        }
    }

    test("a composite signature fails when either component is changed, cut or stripped") {
        SIGNATURES.forEach { algorithm ->
            val composite = checkNotNull(Composite.of(algorithm))
            val pair = bound.generate(composite.type)
            val signature = bound.sign(algorithm = algorithm, key = pair.privateKey, data = DATA)
            val split = composite.postQuantumOutputBytes
            val changedFirst = signature.copyOf().also { bytes -> bytes[0] = (bytes[0] + 1).toByte() }
            val changedLast = signature.copyOf().also { bytes -> bytes[bytes.lastIndex] = (bytes.last() + 1).toByte() }
            val stripped = signature.copyOfRange(fromIndex = 0, toIndex = split)
            val traditional = signature.copyOfRange(fromIndex = split, toIndex = signature.size)
            listOf(changedFirst, changedLast, stripped, traditional, signature + byteArrayOf(0)).forEach { forged ->
                bound.verify(
                    algorithm = algorithm,
                    key = pair.publicKey,
                    data = DATA,
                    signature = forged,
                ) shouldBe false
            }
            val components = checkNotNull(CompositeKeys.publicComponentsOf(composite, pair.publicKey))
            jca.verify(
                algorithm = composite.postQuantumSignature,
                key = components.first,
                data = DATA,
                signature = stripped,
            ) shouldBe false
        }
    }

    test("a composite signature does not verify under another composite of the same components") {
        val first = SignatureAlgorithm.MlDsa65EcdsaP256Sha512
        val second = SignatureAlgorithm.MlDsa44EcdsaP256Sha256
        val pair = bound.generate(checkNotNull(Composite.of(first)).type)
        val signature = bound.sign(algorithm = first, key = pair.privateKey, data = DATA)
        bound.verify(algorithm = second, key = pair.publicKey, data = DATA, signature = signature) shouldBe false
    }

    test("the hint names the missing context only where ML-DSA runs without one") {
        val composite = SignatureAlgorithm.MlDsa87EcdsaP384Sha512
        plain.hintFor(composite).orEmpty() shouldContain "context"
        bound.hintFor(composite).orEmpty() shouldContain POST_QUANTUM
        plain.hintFor(SignatureAlgorithm.MlDsa87).orEmpty() shouldContain POST_QUANTUM
        plain.hintFor(SignatureAlgorithm.Ed25519) shouldBe null
    }

    test("a composite runs only where the platform has every component, its keys and its context") {
        val algorithm = SignatureAlgorithm.MlDsa87EcdsaP384Sha512
        val composite = checkNotNull(Composite.of(algorithm))
        val withoutCurve = CompositeBackend(
            LimitedBackend(
                ContextBoundBackend(jca),
                missingTypes = setOf(KeyType.P384),
                missingAlgorithms = emptySet(),
            ),
        )
        withoutCurve.supports(algorithm) shouldBe false
        withoutCurve.supports(composite.type) shouldBe false
        val withoutDigest = CompositeBackend(
            LimitedBackend(
                ContextBoundBackend(jca),
                missingTypes = emptySet(),
                missingAlgorithms = setOf(composite.digest),
            ),
        )
        withoutDigest.supports(algorithm) shouldBe false
        withoutDigest.supports(composite.type) shouldBe true
        val withoutMlDsa = CompositeBackend(
            LimitedBackend(jca, missingTypes = emptySet(), missingAlgorithms = setOf(SignatureAlgorithm.MlDsa87)),
        )
        withoutMlDsa.hintFor(algorithm).orEmpty() shouldContain POST_QUANTUM
        val withoutMlDsaKeys = CompositeBackend(
            LimitedBackend(jca, missingTypes = setOf(KeyType.MlDsa87), missingAlgorithms = emptySet()),
        )
        withoutMlDsaKeys.supports(algorithm) shouldBe false
        withoutMlDsaKeys.supports(composite.type) shouldBe false
        plain.hintFor(KemAlgorithm.MlKem1024P384).orEmpty() shouldContain POST_QUANTUM
        bound.supports(SignatureAlgorithm.Ed25519) shouldBe true
        bound.supports(KeyType.Ed25519) shouldBe true
    }
})
