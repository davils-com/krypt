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

@file:OptIn(LegacyCryptography::class)

package com.davils.krypt.primitive.password

import com.davils.kore.core.outcome.Outcome
import com.davils.krypt.core.LegacyCryptography
import com.davils.krypt.core.SecretText
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.environment
import com.davils.krypt.core.policy.CryptoPolicy
import com.davils.krypt.core.policy.CryptoProfile
import com.davils.krypt.core.policy.cryptoPolicy
import com.davils.krypt.primitive.Crypto
import com.davils.krypt.primitive.CryptoException
import com.davils.krypt.primitive.Verification
import com.davils.krypt.primitive.fixture.crypto
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.datatest.withData
import io.kotest.matchers.shouldBe
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

private const val PASSWORD: String = "password"
private const val BCRYPT_BODY: String = "CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"
private const val BCRYPT: String = $$"$2b$05$$$BCRYPT_BODY"
private const val SCRYPT: String =
    $$"$scrypt$ln=8,r=8,p=1$WKs1xljLudd6z9kbY0wpJQ$yCR4iDZYDKv+iEJj6yHY0lv/epnfB6f/w1EbXrsJOuQ"
private const val ARGON2_TAIL: String = $$"c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4"
private const val ARGON2: String = $$"$argon2id$v=19$m=256,t=2,p=1$$$ARGON2_TAIL"
private const val PBKDF2: String =
    $$"$pbkdf2-sha256$6400$0ZrzXitFSGltTQnBWOsdAw$Y11AchqV4b0sUisdZd0Xr97KWoymNE0LNNrnEgY4H9M"
private const val PBKDF2_SHA1: String = $$"$pbkdf2$1212$OB.dtnSEXZK8U5cgxU/GYQ$y5LKPOplRmok7CZp/aqVDVg8zGI"

private val verifier: ForeignPasswordVerifier = ForeignPasswordVerifier(crypto)

private fun refusing(policy: CryptoPolicy): ForeignPasswordVerifier =
    ForeignPasswordVerifier(Crypto(environment { this.policy = policy }))

private suspend fun ForeignPasswordVerifier.shouldRefuse(encoded: String, failure: ForeignPasswordFailure) {
    inspect(encoded) shouldBe Outcome.Failure(failure)
    verify(SecretText.of(PASSWORD), encoded) shouldBe Outcome.Failure(failure)
}

class ForeignPasswordVerifierTest : FunSpec({
    context("inspecting tells the format without the work") {
        withData(
            listOf(
                BCRYPT to ForeignPasswordFormat.Bcrypt,
                $$"$2b$15$$$BCRYPT_BODY" to ForeignPasswordFormat.Bcrypt,
                SCRYPT to ForeignPasswordFormat.Scrypt,
                $$"$argon2d$v=19$m=131072,t=8,p=4$$$ARGON2_TAIL" to ForeignPasswordFormat.Argon2d,
                $$"$argon2i$m=131072,t=8,p=4$$$ARGON2_TAIL" to ForeignPasswordFormat.Argon2i,
                ARGON2 to ForeignPasswordFormat.Argon2id,
                PBKDF2 to ForeignPasswordFormat.Pbkdf2Sha256,
                $$"$pbkdf2-sha512$i=600000,l=32$$$ARGON2_TAIL" to ForeignPasswordFormat.Pbkdf2Sha512,
            ),
        ) { (encoded, format) -> verifier.inspect(encoded) shouldBe Outcome.Success(format) }
    }

    context("a wrong password is invalid in every format") {
        withData(listOf(BCRYPT, SCRYPT, ARGON2, PBKDF2)) { encoded ->
            listOf("Password", "password ", "", "passwor").forEach { wrong ->
                verifier.verify(SecretText.of(wrong), encoded) shouldBe Outcome.Success(Verification.Invalid)
            }
        }
    }

    test("a password with an unpaired surrogate is never right, nor one with a NUL unless Argon2 tells it apart") {
        val replaced = verifier.verify(SecretText.of("\uD800"), BCRYPT)
        replaced shouldBe Outcome.Success(Verification.Invalid)
        verifier.verify(SecretText.of("U*U"), BCRYPT) shouldBe Outcome.Success(Verification.Valid)
        verifier.verify(SecretText.of("U*U\u0000"), BCRYPT) shouldBe Outcome.Success(Verification.Invalid)
        listOf(SCRYPT, PBKDF2, ARGON2).forEach { encoded ->
            verifier.verify(SecretText.of("$PASSWORD\u0000"), encoded) shouldBe Outcome.Success(Verification.Invalid)
        }
        verifier.verify(SecretText.of("\uD800"), ARGON2) shouldBe Outcome.Success(Verification.Invalid)
    }

    test("a password stays usable after a check and a destroyed one is refused") {
        val password = SecretText.of(PASSWORD)
        verifier.verify(password, ARGON2) shouldBe Outcome.Success(Verification.Valid)
        verifier.verify(password, SCRYPT) shouldBe Outcome.Success(Verification.Valid)
        password.destroy()
        shouldThrow<IllegalStateException> { verifier.verify(password, ARGON2) }
    }

    test("a password is as long as the limit and no longer") {
        val limited = ForeignPasswordVerifier(crypto, ForeignPasswordLimits(maximumPasswordLength = PASSWORD.length))
        limited.verify(SecretText.of(PASSWORD), ARGON2) shouldBe Outcome.Success(Verification.Valid)
        limited.verify(SecretText.of("$PASSWORD!"), ARGON2) shouldBe
            Outcome.Failure(ForeignPasswordFailure.LimitExceeded)
    }

    context("a check ends when its coroutine is cancelled") {
        withData(
            listOf(
                $$"$2b$31$$$BCRYPT_BODY",
                $$"$scrypt$ln=17,r=8,p=255$WKs1xljLudd6z9kbY0wpJQ$yCR4iDZYDKv+iEJj6yHY0lv/epnfB6f/w1EbXrsJOuQ",
                $$"$argon2id$v=19$m=65536,t=1024,p=1$$$ARGON2_TAIL",
            ),
        ) { encoded ->
            val patient = ForeignPasswordVerifier(
                crypto = crypto,
                limits = ForeignPasswordLimits(
                    maximumWorkKib = ForeignPasswordLimits.HARD_MAXIMUM_WORK_KIB,
                    maximumBcryptCost = ForeignPasswordLimits.HARD_MAXIMUM_BCRYPT_COST,
                    maximumParallelism = ForeignPasswordLimits.HARD_MAXIMUM_PARALLELISM,
                ),
            )
            coroutineScope {
                val job = launch(start = CoroutineStart.UNDISPATCHED) {
                    patient.verify(SecretText.of(PASSWORD), encoded)
                }
                job.isActive shouldBe true
                job.cancelAndJoin()
                job.isCancelled shouldBe true
            }
        }
    }

    context("the code of krypt is refused under the policies for validated cryptography") {
        withData(
            nameFn = { policy -> policy.profile.name },
            listOf(
                CryptoPolicy.Fips,
                CryptoPolicy.Cnsa2,
                cryptoPolicy { isFipsProviderRequired = true },
                cryptoPolicy(CryptoProfile.Compatible) { isFipsProviderRequired = true },
                cryptoPolicy(CryptoProfile.PostQuantum) { isFipsProviderRequired = true },
            ),
        ) { policy ->
            val refusing = refusing(policy)
            listOf(BCRYPT, SCRYPT, ARGON2).forEach { encoded ->
                refusing.shouldRefuse(encoded, ForeignPasswordFailure.Refused)
            }
        }
    }

    test("every other policy permits the code of krypt") {
        listOf(CryptoPolicy.Compatible, CryptoPolicy.PostQuantum).forEach { policy ->
            refusing(policy).inspect(ARGON2) shouldBe Outcome.Success(ForeignPasswordFormat.Argon2id)
        }
    }

    test("PBKDF2 obeys the policy") {
        verifier.shouldRefuse(PBKDF2_SHA1, ForeignPasswordFailure.Refused)
        refusing(CryptoPolicy.Cnsa2).shouldRefuse(PBKDF2, ForeignPasswordFailure.Refused)
        val weak = PBKDF2.replace(oldValue = "6400", newValue = "999")
        verifier.shouldRefuse(weak, ForeignPasswordFailure.Refused)
        val strict = refusing(cryptoPolicy { maximumIterations = 1_000_000 })
        strict.shouldRefuse(PBKDF2.replace(oldValue = "6400", newValue = "1000001"), ForeignPasswordFailure.Refused)
        val legacy = refusing(cryptoPolicy { acceptLegacy(DigestAlgorithm.Sha1) })
        legacy.inspect(PBKDF2_SHA1) shouldBe Outcome.Success(ForeignPasswordFormat.Pbkdf2Sha1)
    }

    test("a policy that demands a provider without one throws before PBKDF2 runs") {
        shouldThrow<CryptoException> { refusing(CryptoPolicy.Fips).verify(SecretText.of(PASSWORD), PBKDF2) }
    }
})
