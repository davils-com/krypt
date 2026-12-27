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
import com.davils.krypt.core.encoding.Base64
import com.davils.krypt.core.environment
import com.davils.krypt.core.policy.cryptoPolicy
import com.davils.krypt.primitive.Crypto
import io.kotest.core.spec.style.FunSpec
import io.kotest.datatest.withData
import io.kotest.matchers.shouldBe
import io.kotest.property.Arb
import io.kotest.property.arbitrary.element
import io.kotest.property.arbitrary.int
import io.kotest.property.arbitrary.list
import io.kotest.property.arbitrary.long
import io.kotest.property.checkAll

private const val SALT: String = "AAAAAAAAAAAAAAAAAAAAAA"
private const val HASH: String = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
private const val SHA1_HASH: String = "AAAAAAAAAAAAAAAAAAAAAAAAAAA"
private const val BCRYPT_BODY: String = "CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"
private const val ALPHABET: String = "$$$$,,==.+/-_019aAzZlnrpmtviékß\u0000\uD800 "
private const val LONGEST: Int = 512
private const val PASSWORD: String = "password"
private const val SHORTEST_SALT: Int = 8
private const val LONGEST_SALT: Int = 64
private const val SHORTEST_HASH: Int = 16
private const val LONGEST_HASH: Int = 128
private const val LARGEST_NUMBER: Long = 999_999_999_999_999_999L
private const val LARGEST_SMALL_NUMBER: Int = 40
private const val LONGEST_TAIL: Int = 60
private const val LARGEST_CUT: Int = 120

private val verifier: ForeignPasswordVerifier = ForeignPasswordVerifier(
    Crypto(environment { policy = cryptoPolicy { acceptLegacy(DigestAlgorithm.Sha1) } }),
)

private val STARTS: List<String> = listOf(
    "",
    "$",
    $$"$2b$",
    $$"$2b$04$",
    $$"$2b$04$$$BCRYPT_BODY",
    $$"$scrypt$",
    $$"$scrypt$ln=4,r=1,p=1$",
    $$"$scrypt$ln=4,r=1,p=1$$$SALT$$$HASH",
    $$"$argon2id$",
    $$"$argon2id$v=19$m=8,t=1,p=1$",
    $$"$argon2id$v=19$m=8,t=1,p=1$$$SALT$$$HASH",
    $$"$argon2i$m=8,t=1,p=1$$$SALT",
    $$"$pbkdf2$1000$",
    $$"$pbkdf2-sha256$i=1000,l=32$$$SALT$$$HASH",
    $$"pbkdf2_sha256$1000$saltsalt$",
)

private suspend fun shouldFail(encoded: String, failure: ForeignPasswordFailure) {
    verifier.inspect(encoded) shouldBe Outcome.Failure(failure)
    verifier.verify(SecretText.of(PASSWORD), encoded) shouldBe Outcome.Failure(failure)
}

private fun base64Of(size: Int): String = Base64.encode(bytes = ByteArray(size), padding = false)

class ForeignPasswordTextTest : FunSpec({
    context("a text in no format of the verifier is unknown") {
        withData(
            nameFn = { encoded -> "'$encoded'" },
            listOf(
                "",
                "$",
                PASSWORD,
                $$"$2$05$$$BCRYPT_BODY",
                $$"$2x$05$$$BCRYPT_BODY",
                $$"$2A$05$$$BCRYPT_BODY",
                $$"2a$05$$$BCRYPT_BODY",
                $$" $2a$05$$$BCRYPT_BODY",
                $$"$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/",
                $$"$argon2$v=19$m=8,t=1,p=1$$$SALT$$$HASH",
                $$"$pbkdf2-sha224$i=1000,l=32$$$SALT$$$HASH",
                $$"$pbkdf2_sha256$1000$saltsalt$$$HASH=",
                $$"pbkdf2-sha256$1000$$$SALT$$$HASH",
                $$"pbkdf2_sha512$1000$saltsalt$$$HASH=",
            ),
        ) { encoded -> shouldFail(encoded, ForeignPasswordFailure.UnknownFormat) }
    }

    context("a text that only starts like a format is malformed") {
        withData(
            listOf(
                $$"$2a",
                $$"$2a$",
                $$"$2b$05",
                $$"$2b$5$$$BCRYPT_BODY",
                $$"$2b$005$$$BCRYPT_BODY",
                $$"$2b$+5$$$BCRYPT_BODY",
                $$"$2b$00$$$BCRYPT_BODY",
                $$"$2b$03$$$BCRYPT_BODY",
                $$"$2b$32$$$BCRYPT_BODY",
                $$"$2b$05$$$BCRYPT_BODY$",
                $$"$2b$05$$${BCRYPT_BODY}a",
                $$"$2b$05$$${BCRYPT_BODY.dropLast(1)}",
                $$"$2b$05$$${BCRYPT_BODY.dropLast(1)}X",
                $$"$2b$05$$${BCRYPT_BODY.dropLast(1)}+",
                $$"$2b$05$CCCCCCCCCCCCCCCCCCCCCCE5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
                $$"$scrypt",
                $$"$scrypt$ln=4,r=1,p=1$$$SALT",
                $$"$scrypt$ln=4,r=1,p=1$$$SALT$$$HASH$",
                $$"$scrypt$ln=0,r=1,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=16,r=1,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=4,r=0,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=4,r=1,p=0$$$SALT$$$HASH",
                $$"$scrypt$ln=04,r=1,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=-4,r=1,p=1$$$SALT$$$HASH",
                $$"$scrypt$r=1,ln=4,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=4,r=1$$$SALT$$$HASH",
                $$"$scrypt$ln=4,r=1,p=1,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=4,r=1,p=1$$$SALT==$$$HASH=",
                $$"$scrypt$ln=1024,r=8,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=1000,r=8,p=1$$$SALT==$$$HASH=",
                $$"$argon2id",
                $$"$argon2id$v=19",
                $$"$argon2id$v=19$m=8,t=1,p=1",
                $$"$argon2id$v=19$m=8,t=1,p=1$$$SALT",
                $$"$argon2id$v=18$m=8,t=1,p=1$$$SALT$$$HASH",
                $$"$argon2id$v=019$m=8,t=1,p=1$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=7,t=1,p=1$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=15,t=1,p=2$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=8,t=0,p=1$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=8,t=1,p=0$$$SALT$$$HASH",
                $$"$argon2id$v=19$t=1,m=8,p=1$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=8,t=1,p=1,keyid=AA$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=8,t=1,p=1$c29tZXNh$$$HASH",
                $$"$argon2id$v=19$m=8,t=1,p=1$$$SALT$$${HASH}=",
                $$"$argon2id$v=19$m=8,t=1,p=1$$$SALT$$${HASH.dropLast(1)}B",
                $$"$argon2id$v=19$m=1111111111111111111,t=1,p=1$$$SALT$$$HASH",
                $$"$pbkdf2",
                $$"$pbkdf2$i=1000,l=20$$$SALT$$$SHA1_HASH",
                $$"$pbkdf2-sha1$1000$$$SALT$$$SHA1_HASH",
                $$"$pbkdf2-sha256$i=1000,l=31$$$SALT$$$HASH",
                $$"$pbkdf2-sha256$i=1000$$$SALT$$$HASH",
                $$"$pbkdf2-sha256$i=0,l=32$$$SALT$$$HASH",
                $$"$pbkdf2-sha256$i=1000,l=32$!$$$HASH",
                $$"$pbkdf2-sha256$i=1000,l=32$$$SALT$!",
                $$"$pbkdf2-sha256$0$$$SALT$$$HASH",
                $$"$pbkdf2-sha256$01000$$$SALT$$$HASH",
                $$"$pbkdf2-sha256$1000$$$SALT$$$SHA1_HASH",
                $$"$pbkdf2-sha256$1000$+AAAAAAAAAAAAAAAAAAAAA$$$HASH",
                $$"$pbkdf2-sha256$1000$$$SALT$",
                "pbkdf2_sha256",
                $$"pbkdf2_sha256$1000$saltsalt$$$HASH",
                $$"pbkdf2_sha256$1000$salt salt$$$HASH=",
                $$"pbkdf2_sha256$1000$sältsalt$$$HASH=",
                $$"pbkdf2_sha256$1000$saltsalt$$$SHA1_HASH=",
                $$"pbkdf2_sha256$x$saltsalt$$$HASH=",
            ),
        ) { encoded -> shouldFail(encoded, ForeignPasswordFailure.Malformed) }
    }

    context("a hash one past a default limit is refused, one at the limit is not") {
        withData(
            listOf(
                $$"$2b$15$$$BCRYPT_BODY" to $$"$2b$16$$$BCRYPT_BODY",
                $$"$scrypt$ln=17,r=8,p=1$$$SALT$$$HASH" to $$"$scrypt$ln=17,r=9,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=17,r=8,p=8$$$SALT$$$HASH" to $$"$scrypt$ln=17,r=8,p=9$$$SALT$$$HASH",
                $$"$scrypt$ln=131072,r=8,p=1$$$SALT==$$$HASH=" to $$"$scrypt$ln=262144,r=8,p=1$$$SALT==$$$HASH=",
                $$"$scrypt$ln=1,r=8,p=16$$$SALT$$$HASH" to $$"$scrypt$ln=1,r=8,p=17$$$SALT$$$HASH",
                $$"$scrypt$ln=1,r=131072,p=1$$$SALT$$$HASH" to $$"$scrypt$ln=1,r=131073,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=1,r=65536,p=2$$$SALT$$$HASH" to $$"$scrypt$ln=1,r=65536,p=3$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=131072,t=8,p=1$$$SALT$$$HASH" to $$"$argon2id$v=19$m=131073,t=1,p=1$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=65536,t=16,p=1$$$SALT$$$HASH" to $$"$argon2id$v=19$m=65536,t=17,p=1$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=136,t=1,p=16$$$SALT$$$HASH" to $$"$argon2id$v=19$m=136,t=1,p=17$$$SALT$$$HASH",
                $$"$pbkdf2-sha256$5000000$$$SALT$$$HASH" to $$"$pbkdf2-sha256$5000001$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=8,t=1,p=1$$${base64Of(SHORTEST_SALT)}$$$HASH" to
                    $$"$scrypt$ln=1,r=1,p=1$$${base64Of(SHORTEST_SALT - 1)}$$$HASH",
                $$"$argon2id$v=19$m=8,t=1,p=1$$${base64Of(LONGEST_SALT)}$$$HASH" to
                    $$"$argon2id$v=19$m=8,t=1,p=1$$${base64Of(LONGEST_SALT + 1)}$$$HASH",
                $$"$argon2id$v=19$m=8,t=1,p=1$$$SALT$$${base64Of(SHORTEST_HASH)}" to
                    $$"$argon2id$v=19$m=8,t=1,p=1$$$SALT$$${base64Of(SHORTEST_HASH - 1)}",
                $$"$pbkdf2-sha256$i=1000,l=128$$$SALT$$${base64Of(LONGEST_HASH)}" to
                    $$"$pbkdf2-sha256$i=1000,l=129$$$SALT$$${base64Of(LONGEST_HASH + 1)}",
            ),
        ) { (atLimit, pastLimit) ->
            verifier.inspect(atLimit).isSuccess shouldBe true
            shouldFail(pastLimit, ForeignPasswordFailure.LimitExceeded)
        }
    }

    test("the iterations of PBKDF2 count once for every block of the hash") {
        val limits = ForeignPasswordLimits(maximumIterations = 4_000)
        val bounded = ForeignPasswordVerifier(Crypto(), limits)
        val one = "A".repeat(43)
        val two = "A".repeat(44)
        bounded.inspect($$"$pbkdf2-sha256$i=4000,l=32$$$SALT$$$one") shouldBe
            Outcome.Success(ForeignPasswordFormat.Pbkdf2Sha256)
        bounded.inspect($$"$pbkdf2-sha256$i=2000,l=33$$$SALT$$$two") shouldBe
            Outcome.Success(ForeignPasswordFormat.Pbkdf2Sha256)
        bounded.inspect($$"$pbkdf2-sha256$i=2001,l=33$$$SALT$$$two") shouldBe
            Outcome.Failure(ForeignPasswordFailure.LimitExceeded)
    }

    test("the passes of Argon2 are bounded on their own") {
        val limits = ForeignPasswordLimits(maximumIterations = 2)
        val bounded = ForeignPasswordVerifier(Crypto(), limits)
        bounded.inspect($$"$argon2id$v=19$m=8,t=2,p=1$$$SALT$$$HASH").isSuccess shouldBe true
        bounded.inspect($$"$argon2id$v=19$m=8,t=3,p=1$$$SALT$$$HASH") shouldBe
            Outcome.Failure(ForeignPasswordFailure.LimitExceeded)
    }

    test("a text is as long as the limit and no longer, whatever it holds") {
        shouldFail("x".repeat(LONGEST), ForeignPasswordFailure.UnknownFormat)
        shouldFail("x".repeat(LONGEST + 1), ForeignPasswordFailure.LimitExceeded)
        shouldFail("$".repeat(LONGEST), ForeignPasswordFailure.UnknownFormat)
    }

    context("parameters beyond every limit are refused before any memory is taken") {
        withData(
            listOf(
                $$"$scrypt$ln=63,r=8,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=30,r=999999999999999999,p=999999999999999999$$$SALT$$$HASH",
                $$"$scrypt$ln=30,r=131072,p=1$$$SALT$$$HASH",
                $$"$scrypt$ln=576460752303423488,r=8,p=1$$$SALT==$$$HASH=",
                $$"$argon2id$v=19$m=2147483647,t=2147483647,p=16$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=4294967296,t=1,p=1$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=999999999999999999,t=999999999999999999,p=1$$$SALT$$$HASH",
                $$"$pbkdf2-sha256$4294968296$$$SALT$$$HASH",
            ),
        ) { encoded -> shouldFail(encoded, ForeignPasswordFailure.LimitExceeded) }
    }

    test("no parameters pass that the limits forbid") {
        val numbers = Arb.long(min = 0L, max = LARGEST_NUMBER)
        checkAll(genA = numbers, genB = numbers, genC = Arb.int(0..LARGEST_SMALL_NUMBER)) { first, second, small ->
            val encodings = listOf(
                $$"$argon2id$v=19$m=$$first,t=$$small,p=1$$$SALT$$$HASH",
                $$"$argon2id$v=19$m=$$small,t=$$first,p=$$second$$$SALT$$$HASH",
                $$"$scrypt$ln=$$small,r=$$first,p=$$second$$$SALT$$$HASH",
                $$"$scrypt$ln=$$first,r=$$small,p=1$$$SALT==$$$HASH=",
                $$"$pbkdf2-sha256$$$first$$$SALT$$$HASH",
            )
            val excessive = encodings.filter { first > ForeignPasswordLimits.HARD_MAXIMUM_WORK_KIB }
            excessive.forEach { encoded ->
                verifier.verify(SecretText.of(PASSWORD), encoded).isFailure shouldBe true
            }
        }
    }

    test("no text makes the verifier throw, and checking agrees with inspecting") {
        val tails = Arb.list(gen = Arb.element(ALPHABET.toList()), range = 0..LONGEST_TAIL)
        checkAll(genA = Arb.element(STARTS), genB = tails, genC = Arb.int(0..LARGEST_CUT)) { start, tail, cut ->
            val text = tail.joinToString(separator = "")
            listOf(start + text, start.take(cut) + text + start.drop(cut), start.take(cut)).forEach { encoded ->
                val inspected = verifier.inspect(encoded)
                val verified = verifier.verify(SecretText.of(PASSWORD), encoded)
                verified.isSuccess shouldBe inspected.isSuccess
            }
        }
    }
})
