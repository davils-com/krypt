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

package com.davils.krypt.authority

import com.davils.kore.core.outcome.failureOrNull
import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.authority.fixture.NOW
import com.davils.krypt.authority.fixture.TestAuthority
import com.davils.krypt.authority.fixture.crypto
import com.davils.krypt.authority.fixture.issued
import com.davils.krypt.authority.fixture.rootAuthority
import com.davils.krypt.authority.fixture.serverRequest
import com.davils.krypt.authority.policy.issuancePolicy
import com.davils.krypt.authority.profile.CertificateProfile
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.x509.Certificate
import com.davils.krypt.x509.Certificates
import com.davils.krypt.x509.extension.KeyPurposes
import com.davils.krypt.x509.extension.KeyUsage
import com.davils.krypt.x509.path.PathValidation
import com.davils.krypt.x509.path.PathValidator
import com.davils.krypt.x509.path.TrustAnchor
import com.davils.krypt.x509.path.ValidationParameters
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContain
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf

private val COMPOSITE: SignatureAlgorithm = SignatureAlgorithm.MlDsa87EcdsaP384Sha512

private val SLH_DSA_ROOT: KeyType = KeyType.SlhDsaSha2Fast128

private val SLH_DSA_LEAF: KeyType = KeyType.SlhDsaShakeFast128

private val KEMS: List<KeyType> =
    listOf(KeyType.MlKem768, KeyType.MlKem1024, KeyType.MlKem768X25519, KeyType.MlKem1024P384)

private fun typeOf(certificate: Certificate): KeyType? = certificate.publicKey?.let { key ->
    KeyType.entries.singleOrNull { type ->
        type.family == key.family && type.bits == key.bits && type.curve == key.curve
    }
}

private fun decoded(certificate: Certificate): Certificate? {
    val decoded = Certificates(crypto).decode(certificate.encoded)
    return decoded.getOrNull()
}

private suspend fun validated(root: TestAuthority, leaf: Certificate): PathValidation {
    val validator = PathValidator(crypto, listOf(TrustAnchor.of(root.authority.certificate)))
    val parameters = ValidationParameters(at = NOW, purpose = KeyPurposes.ServerAuth, isRevocationRequired = false)
    return validator.validate(leaf, emptyList(), parameters)
}

private suspend fun issuesWithSlhDsa() {
    val root = rootAuthority(type = SLH_DSA_ROOT)
    root.authority.certificate.signatureAlgorithm shouldBe SignatureAlgorithm.SlhDsaSha2Fast128
    val leaf = root.authority.issued(serverRequest(type = SLH_DSA_LEAF))
    leaf.signatureAlgorithm shouldBe SignatureAlgorithm.SlhDsaSha2Fast128
    typeOf(leaf) shouldBe SLH_DSA_LEAF
    decoded(leaf) shouldBe leaf
    validated(root, leaf).shouldBeInstanceOf<PathValidation.Valid>()
}

private suspend fun refusesSlhDsa() {
    val failure = shouldThrow<UnsupportedAlgorithmException> { rootAuthority(type = SLH_DSA_ROOT) }
    failure.hint.shouldNotBeNull()
}

class PostQuantumIssuanceTest : FunSpec({
    test("a root of ML-DSA-87 issues a certificate of a composite key that decodes and validates") {
        val root = rootAuthority(type = KeyType.MlDsa87)
        val leaf = root.authority.issued(serverRequest(type = KeyType.MlDsa87EcdsaP384))
        leaf.signatureAlgorithm shouldBe SignatureAlgorithm.MlDsa87
        leaf.publicKey?.family shouldBe KeyFamily.CompositeMlDsa
        typeOf(leaf) shouldBe KeyType.MlDsa87EcdsaP384
        leaf.extensions.keyUsage shouldBe setOf(KeyUsage.DigitalSignature)
        decoded(leaf) shouldBe leaf
        validated(root, leaf).shouldBeInstanceOf<PathValidation.Valid>()
    }

    test("a composite root signs where the platform takes an ML-DSA context and is refused elsewhere") {
        val isSupported = crypto.capabilities.supports(COMPOSITE)
        if (isSupported) {
            val root = rootAuthority(type = KeyType.MlDsa87EcdsaP384)
            root.authority.certificate.signatureAlgorithm shouldBe COMPOSITE
            val leaf = root.authority.issued(serverRequest(type = KeyType.P384))
            leaf.signatureAlgorithm shouldBe COMPOSITE
            decoded(leaf) shouldBe leaf
            validated(root, leaf).shouldBeInstanceOf<PathValidation.Valid>()
        }
        if (!isSupported) {
            val failure = shouldThrow<UnsupportedAlgorithmException> { rootAuthority(type = KeyType.MlDsa87EcdsaP384) }
            failure.hint.shouldNotBeNull()
        }
    }

    test("a root of SLH-DSA issues certificates that decode and validate where the platform has it") {
        when (crypto.capabilities.supports(SLH_DSA_ROOT)) {
            true -> issuesWithSlhDsa()
            false -> refusesSlhDsa()
        }
        issuancePolicy {}.keyFamilies shouldContain KeyFamily.SlhDsa
    }

    test("a key of a KEM is issued for key encipherment only") {
        val root = rootAuthority()
        KEMS.forEach { type ->
            val request = serverRequest(type = type, profile = CertificateProfile.KeyEncapsulation)
            val certificate = root.authority.issued(request)
            certificate.extensions.keyUsage shouldBe setOf(KeyUsage.KeyEncipherment)
            typeOf(certificate) shouldBe type
            root.authority.issue(serverRequest(type = type)).failureOrNull() shouldBe IssuanceFailure.KeyNotPermitted
        }
        val signing = serverRequest(type = KeyType.P256, profile = CertificateProfile.KeyEncapsulation)
        root.authority.issue(signing).failureOrNull() shouldBe IssuanceFailure.KeyNotPermitted
        val rsa = serverRequest(type = KeyType.Rsa3072, profile = CertificateProfile.KeyEncapsulation)
        val enciphering = root.authority.issued(rsa)
        enciphering.extensions.keyUsage shouldBe setOf(KeyUsage.KeyEncipherment)
    }

    test("a policy for post-quantum issuance refuses classical keys") {
        val policy = issuancePolicy {
            keyFamilies(KeyFamily.CompositeMlDsa, KeyFamily.MlDsa, KeyFamily.CompositeMlKem, KeyFamily.MlKem)
        }
        val root = rootAuthority(policy = policy, type = KeyType.MlDsa87)
        val classical = listOf(KeyType.P384, KeyType.Ed25519, KeyType.Rsa3072)
        classical.forEach { type ->
            root.authority.issue(serverRequest(type = type)).failureOrNull() shouldBe IssuanceFailure.KeyNotPermitted
        }
        val hybrid = root.authority.issued(serverRequest(type = KeyType.MlDsa65EcdsaP256))
        typeOf(hybrid) shouldBe KeyType.MlDsa65EcdsaP256
    }
})
