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
import com.davils.krypt.primitive.Verification
import com.davils.krypt.primitive.fixture.hex
import io.kotest.core.spec.style.FunSpec
import io.kotest.datatest.withData
import io.kotest.matchers.shouldBe

private const val PASSWORD: String = "password"
private const val DIGITS: String = "0123456789"
private const val DIGITS_REPEATED: Int = 26
private const val LETTERS: String = "abcdefghijklmnopqrstuvwxyz"
private const val SYMBOLS: String = "~!@#$%^&*()      ~!@#$%^&*()PNBFRD"
private const val SEVENTY_TWO: String = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
private const val GREEK: String = "\u0399\u03c9\u03b1\u03bd\u03bd\u03b7\u03c2"
private const val MIXED: String = "t\u00e1\u0411\u2113\u0259"
private const val RFC_SCRYPT_PARALLEL: String =
    "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162" +
        "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"
private const val RFC_SCRYPT_LARGE: String =
    "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2" +
        "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"

private val WRAPPING_LENGTHS: List<Int> = listOf(254, 255, 256, 257)

private val legacy: ForeignPasswordVerifier = ForeignPasswordVerifier(
    crypto = Crypto(environment { policy = cryptoPolicy { acceptLegacy(DigestAlgorithm.Sha1) } }),
    limits = ForeignPasswordLimits(saltBytes = 4..64),
)

private fun scryptOf(parameters: String, salt: String, hash: String): String {
    val encodedSalt = Base64.encode(bytes = salt.encodeToByteArray(), padding = false)
    val encodedHash = Base64.encode(bytes = hex(hash), padding = false)
    return $$"$scrypt$$$parameters$$$encodedSalt$$$encodedHash"
}

private suspend fun shouldMatchOnly(password: String, encoded: String) {
    legacy.verify(SecretText.of(password), encoded) shouldBe Outcome.Success(Verification.Valid)
    legacy.verify(SecretText.of("x$password"), encoded) shouldBe Outcome.Success(Verification.Invalid)
}

class ForeignPasswordVectorsTest : FunSpec({
    context("bcrypt: crypt_blowfish, jBCrypt and passlib") {
        withData(
            listOf(
                "U*U" to $$"$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW",
                "U*U*" to $$"$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK",
                "U*U*U" to $$"$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a",
                "" to $$"$2a$05$CCCCCCCCCCCCCCCCCCCCC.7uG0VCzI2bS7j6ymqJi9CdcdxiRTWNy",
                "" to $$"$2a$06$DCq7YPn5Rq63x1Lad4cll.TV4S6ytwfsfvkgY8jIucDrjc8deX1s.",
                "a" to $$"$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe",
                "abc" to $$"$2a$06$If6bvum7DFjUnE9p2uDeDu0YHzrHM6tf.iqN8.yx.jNN1ILEf7h0i",
                LETTERS to $$"$2a$06$.rCVZVOThsIa97pEDOxvGuRRgzG64bvtJ0938xuqzv18d3ZpQhstC",
                SYMBOLS to $$"$2a$06$fPIsBO8qRqkjj273rfaOI.HtSV9jLDpTbZn782DC6/t7qT67P6FfO",
                MIXED to $$"$2a$05$Z17AXnnlpzddNUvnC6cZNOSwMA/8oNiKnHTHTwLlBijfucQQlHjaG",
                MIXED to $$"$2b$05$Z17AXnnlpzddNUvnC6cZNOSwMA/8oNiKnHTHTwLlBijfucQQlHjaG",
                "\u0451" to $$"$2y$05$6bNw2HLQYeqHYyBfLMsv/OUcZd0LKP39b87nBw3.S2tVZSqiQX6eu",
            ),
        ) { (password, encoded) -> shouldMatchOnly(password, encoded) }
    }

    test("bcrypt reads the first 72 bytes and no more") {
        val encoded = $$"$2a$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui"
        shouldMatchOnly(SEVENTY_TWO + "chars after 72 are ignored", encoded)
        shouldMatchOnly(SEVENTY_TWO, encoded)
        legacy.verify(SecretText.of(SEVENTY_TWO.dropLast(1)), encoded) shouldBe Outcome.Success(Verification.Invalid)
    }

    context("bcrypt does not wrap around for passwords of 254 bytes and more, as old OpenBSD did") {
        withData(WRAPPING_LENGTHS) { length ->
            val password = DIGITS.repeat(DIGITS_REPEATED).take(length)
            shouldMatchOnly(password, $$"$2a$04$R1lJ2gkNaoPGdafE.H.16.1MKHPvmKwryeulRe225LKProWYwt9Oi")
        }
    }

    context("scrypt: RFC 7914 section 12, passlib and Ory Kratos") {
        withData(
            listOf(
                PASSWORD to scryptOf(parameters = "ln=10,r=8,p=16", salt = "NaCl", hash = RFC_SCRYPT_PARALLEL),
                "pleaseletmein" to
                    scryptOf(parameters = "ln=14,r=8,p=1", salt = "SodiumChloride", hash = RFC_SCRYPT_LARGE),
                PASSWORD to $$"$scrypt$ln=8,r=8,p=1$WKs1xljLudd6z9kbY0wpJQ$yCR4iDZYDKv+iEJj6yHY0lv/epnfB6f/w1EbXrsJOuQ",
                "test" to $$"$scrypt$ln=16384,r=8,p=1$2npRo7P03Mt8keSoMbyD/tKFWyUzjiQf2svUaNDSrhA=$" +
                    "MiCzNcIplSMqSBrm4HckjYqYhaVPPjTARTzwB1cVNYE=",
            ),
        ) { (password, encoded) -> shouldMatchOnly(password, encoded) }
    }

    context("Argon2: the reference implementation and Ory Kratos") {
        withData(
            listOf(
                PASSWORD to $$"$argon2i$v=19$m=256,t=2,p=1$c29tZXNhbHQ$iekCn0Y3spW+sCcFanM2xBT63UP2sghkUoHLIUpWRS8",
                PASSWORD to $$"$argon2i$v=19$m=256,t=2,p=2$c29tZXNhbHQ$T/XOJ2mh1/TIpJHfCdQan76Q5esCFVoT5MAeIM1Oq2E",
                PASSWORD to $$"$argon2id$v=19$m=256,t=2,p=1$c29tZXNhbHQ$nf65EOgLrQMR/uIPnA4rEsF5h7TKyQwu9U1bMCHGi/4",
                PASSWORD to $$"$argon2id$v=19$m=256,t=2,p=2$c29tZXNhbHQ$bQk8UB/VmZZF4Oo79iDXuL5/0ttZwg2f/5U52iv1cDc",
                PASSWORD to $$"$argon2i$m=256,t=2,p=1$c29tZXNhbHQ$/U3YPXYsSb3q9XxHvc0MLxur+GP960kN9j7emXX8zwY",
                PASSWORD to $$"$argon2i$v=16$m=256,t=2,p=2$c29tZXNhbHQ$tsEVYKap1h6scGt5ovl9aLRGOqOth+AMB+KwHpDFZPs",
                "test" to $$"$argon2id$v=19$m=32,t=2,p=4$cm94YnRVOW5jZzFzcVE4bQ$MNzk5BtR2vUhrp6qQEjRNw",
                "test" to
                    $$"$argon2id$v=19$m=32,t=5,p=4$cm94YnRVOW5jZzFzcVE4bQ$fBxypOL0nP/zdPE71JtAV71i487LbX3fJI5PoTN6Lp4",
            ),
        ) { (password, encoded) -> shouldMatchOnly(password, encoded) }
    }

    context("the memory the default limits permit is there on every target: passlib and OpenSSL") {
        withData(
            listOf(
                $$"$scrypt$ln=16,r=8,p=1$aM15713r3Xsvxbi31lqr1Q$nFNh2CVHVjNldFVKDHDlm4CbdRSCdEBsjjJxD+iCs5E",
                $$"$argon2id$v=19$m=131072,t=1,p=4$c29tZXNhbHQ$4/WZWsDPpFRW10fsRaOaiKHLGQGToqLH5B/+ENzR2Lk",
            ),
        ) { encoded ->
            legacy.verify(SecretText.of(PASSWORD), encoded) shouldBe Outcome.Success(Verification.Valid)
        }
    }

    context("PBKDF2: passlib, Ory Kratos and Django") {
        withData(
            listOf(
                PASSWORD to $$"$pbkdf2-sha256$6400$0ZrzXitFSGltTQnBWOsdAw$Y11AchqV4b0sUisdZd0Xr97KWoymNE0LNNrnEgY4H9M",
                PASSWORD to $$"$pbkdf2-sha256$8000$XAuBMIYQQogxRg$tRRlz8hYn63B9LYiCd6PRo6FMiunY9ozmMMI3srxeRE",
                PASSWORD to $$"$pbkdf2-sha256$6400$.6UI/S.nXIk8jcbdHx3Fhg$98jZicV16ODfEsEZeYPGHU3kbrUrvUEXOPimVSQDD44",
                GREEK to $$"$pbkdf2-sha256$1212$3SABFJGDtyhrQMVt1uABPw$WyaUoqCLgvz97s523nF4iuOqZNbp5Nt8do/cuaa7AiI",
                PASSWORD to $$"$pbkdf2-sha512$1212$RHY0Fr3IDMSVO/RSZyb5ow$eNLfBK.eVozomMr.1gYa1" +
                    "7k9B7KIK25NOEshvhrSX.esqY3s.FvWZViXz4KoLlQI.BzY/YTNJOiKc5gBYFYGww",
                PASSWORD to $$"$pbkdf2$1212$OB.dtnSEXZK8U5cgxU/GYQ$y5LKPOplRmok7CZp/aqVDVg8zGI",
                GREEK to $$"$pbkdf2$1212$THDqatpidANpadlLeTeOEg$HV3oi1k5C5LQCgG1BMOL.BX4YZc",
                "test" to $$"$pbkdf2-sha256$i=100000,l=32$1jP+5Zxpxgtee/iPxGgOz0RfE9/KJuDElP1ley4VxXc$" +
                    "QJxzfvdbHYBpydCbHoFg3GJEqMFULwskiuqiJctoYpI",
                "test" to $$"$pbkdf2-sha512$i=100000,l=32$bdHBpn7OWOivJMVJypy2UqR0UnaD5prQXRZevj/05YU$" +
                    "+wArTfv1a+bNGO1iZrmEdVjhA+lL11wF4/IxpgYfPwc",
                PASSWORD to $$"pbkdf2_sha256$10000$s1w0UXDd00XB$+4ORmyvVWAQvoAEWlDgN34vlaJx1ZTZpa1pCSRey2Yk=",
                "l\u00e8tmein" to $$"pbkdf2_sha1$1800000$seasalt2$MEx5Z/KZ384PO7zdMHxMvXH2k3g=",
            ),
        ) { (password, encoded) -> shouldMatchOnly(password, encoded) }
    }
})
