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

package com.davils.krypt.core.policy

import com.davils.kore.core.validation.report.ValidationException
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.AsymmetricEncryptionAlgorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyAgreementAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.KeyWrapAlgorithm
import com.davils.krypt.core.algorithm.MacAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain

class AlgorithmDefaultsTest : FunSpec({
    test("the modern profile defaults to the post-quantum composites at the level of CNSA 2.0") {
        val defaults = CryptoPolicy.Modern.defaults
        defaults.all shouldContainExactly listOf(
            SignatureAlgorithm.MlDsa87EcdsaP384Sha512,
            KemAlgorithm.MlKem1024P384,
            AeadAlgorithm.Aes256Gcm,
            KeyWrapAlgorithm.Aes256Kw,
            DigestAlgorithm.Sha384,
            MacAlgorithm.HmacSha384,
            KdfAlgorithm.HkdfSha384,
            KdfAlgorithm.Pbkdf2Sha512,
        )
    }

    test("the post-quantum and FIPS profiles share the defaults of the modern profile") {
        CryptoPolicy.PostQuantum.defaults.all shouldBe CryptoPolicy.Modern.defaults.all
        CryptoPolicy.Fips.defaults.all shouldBe CryptoPolicy.Modern.defaults.all
    }

    test("the CNSA 2.0 profile defaults to the pure post-quantum algorithms") {
        val defaults = CryptoPolicy.Cnsa2.defaults
        defaults.signature shouldBe SignatureAlgorithm.MlDsa87
        defaults.kem shouldBe KemAlgorithm.MlKem1024
        defaults.digest shouldBe DigestAlgorithm.Sha384
    }

    test("the compatible profile defaults to traditional algorithms a browser has") {
        val defaults = CryptoPolicy.Compatible.defaults
        defaults.all shouldContainExactly listOf(
            SignatureAlgorithm.Ed25519,
            KemAlgorithm.DhkemX25519,
            AeadAlgorithm.Aes256Gcm,
            KeyWrapAlgorithm.Aes256Kw,
            DigestAlgorithm.Sha256,
            MacAlgorithm.HmacSha256,
            KdfAlgorithm.HkdfSha256,
            KdfAlgorithm.Pbkdf2Sha256,
        )
    }

    test("every profile permits its own defaults for anything new") {
        CryptoProfile.entries.forEach { profile ->
            val policy = cryptoPolicy(profile) {}
            policy.defaults.all.forEach { algorithm -> policy.permits(algorithm, AlgorithmUse.Protect) shouldBe true }
        }
    }

    test("a caller changes a default within the policy") {
        val policy = cryptoPolicy {
            defaults {
                signature = SignatureAlgorithm.MlDsa65EcdsaP384Sha512
                kem = KemAlgorithm.MlKem768X25519
            }
        }
        policy.defaults.signature shouldBe SignatureAlgorithm.MlDsa65EcdsaP384Sha512
        policy.defaults.kem shouldBe KemAlgorithm.MlKem768X25519
        policy.toString() shouldContain "signature=MLDSA65-ECDSA-P384-SHA512"
    }

    test("a default the policy does not permit for anything new is refused") {
        val failure = shouldThrow<ValidationException> {
            cryptoPolicy {
                forbid(SignatureAlgorithm.MlDsa87EcdsaP384Sha512)
            }
        }
        failure.message shouldContain "MLDSA87-ECDSA-P384-SHA512"
        shouldThrow<ValidationException> {
            cryptoPolicy(CryptoProfile.Cnsa2) {
                defaults { kem = KemAlgorithm.MlKem1024P384 }
            }
        }
    }

    test("the post-quantum profile refuses every traditional asymmetric algorithm for anything new") {
        val policy = CryptoPolicy.PostQuantum
        listOf(
            SignatureAlgorithm.Ed25519,
            SignatureAlgorithm.EcdsaSha384,
            SignatureAlgorithm.RsaPssSha256,
            KemAlgorithm.DhkemX25519,
            KemAlgorithm.DhkemP384,
            KeyAgreementAlgorithm.EcdhP384,
            AsymmetricEncryptionAlgorithm.RsaOaepSha256,
        ).forEach { algorithm ->
            policy.permits(algorithm, AlgorithmUse.Protect) shouldBe false
            policy.permits(algorithm, AlgorithmUse.Verify) shouldBe true
        }
        policy.permits(SignatureAlgorithm.MlDsa87, AlgorithmUse.Protect) shouldBe true
        policy.permits(SignatureAlgorithm.MlDsa44Ed25519Sha512, AlgorithmUse.Protect) shouldBe true
        policy.permits(KemAlgorithm.MlKem768X25519, AlgorithmUse.Protect) shouldBe true
        policy.permits(AeadAlgorithm.Aes256Gcm, AlgorithmUse.Protect) shouldBe true
    }

    test("the modern profile still runs a traditional algorithm a caller names") {
        CryptoPolicy.Modern.permits(SignatureAlgorithm.Ed25519, AlgorithmUse.Protect) shouldBe true
        CryptoPolicy.Modern.permits(KemAlgorithm.DhkemX25519, AlgorithmUse.Protect) shouldBe true
    }

    test("the CNSA 2.0 profile accepts the P-384 composites only to verify") {
        val policy = CryptoPolicy.Cnsa2
        policy.permits(SignatureAlgorithm.MlDsa87EcdsaP384Sha512, AlgorithmUse.Protect) shouldBe false
        policy.permits(SignatureAlgorithm.MlDsa87EcdsaP384Sha512, AlgorithmUse.Verify) shouldBe true
        policy.permits(KemAlgorithm.MlKem1024P384, AlgorithmUse.Verify) shouldBe true
        policy.permits(SignatureAlgorithm.MlDsa65EcdsaP256Sha512, AlgorithmUse.Verify) shouldBe false
    }

    test("the FIPS profile refuses the X25519 composite, which is not FIPS approved") {
        CryptoPolicy.Fips.permits(KemAlgorithm.MlKem768X25519, AlgorithmUse.Protect) shouldBe false
        CryptoPolicy.Fips.permits(KemAlgorithm.MlKem1024P384, AlgorithmUse.Protect) shouldBe true
    }

    test("every composite is post-quantum and every composite key type has a composite family") {
        val signatures = SignatureAlgorithm.entries.filter { algorithm -> algorithm.family == KeyFamily.CompositeMlDsa }
        signatures.forEach { algorithm -> algorithm.isPostQuantum shouldBe true }
        val kems = KemAlgorithm.entries.filter { algorithm -> algorithm.family == KeyFamily.CompositeMlKem }
        kems.forEach { algorithm -> algorithm.isPostQuantum shouldBe true }
        KeyType.MlDsa87EcdsaP384.family shouldBe KeyFamily.CompositeMlDsa
        KeyType.MlKem1024P384.family shouldBe KeyFamily.CompositeMlKem
    }
})
