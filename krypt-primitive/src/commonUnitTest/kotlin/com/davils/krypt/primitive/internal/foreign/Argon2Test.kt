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

package com.davils.krypt.primitive.internal.foreign

import com.davils.krypt.primitive.fixture.hex
import com.davils.krypt.primitive.fixture.hexOf
import io.kotest.core.spec.style.FunSpec
import io.kotest.datatest.withData
import io.kotest.matchers.shouldBe
import kotlinx.io.bytestring.ByteString

private const val RFC_MEMORY_KIB: Int = 32
private const val UNEVEN_MEMORY_KIB: Int = 4_099
private const val PASSES: Int = 3
private const val RFC_LANES: Int = 4
private const val UNEVEN_LANES: Int = 3
private const val PASSWORD: String = "0101010101010101010101010101010101010101010101010101010101010101"
private const val PLAIN_PASSWORD: String = "password"
private const val PLAIN_SALT: String = "somesalt"
private const val SALT: String = "02020202020202020202020202020202"
private const val SECRET: String = "0303030303030303"
private const val ASSOCIATED_DATA: String = "040404040404040404040404"
private const val VERSION_10: Int = Argon2Parameters.VERSION_10
private const val VERSION_13: Int = Argon2Parameters.VERSION_13
private const val LARGE_D: String =
    "ab8ab588bd77cafcc242a0906602efc904694a3ea3b7c68597515079c59d313fa2a7dd38164283b08f2b36fbfe1e5f7903bd462d" +
        "9c21d6e15287d5d3cd97da185077ad57458c649e2f294ef06402e00b326fb9a11ad3e6a84a2ba7d604871d6985cf6b05"
private const val LARGE_I: String =
    "c77197bf3524ce6ed17e88e08d60ed82fae663bc6c10e4b42b1b5099e021530e48126ad615de7fd118133b102a48e4ab1e3a0a98" +
        "2dec64efb56a650b30184265dede522fb0d0aa55c4fdb0ab3ad480387e763320ed60166c6e25fa2c03269d84eac20493"
private const val LARGE_ID: String =
    "146a6549addd66bc4b80f2fbcc43514253cc76c5f4ec9bab252b0453af2dfaaca10ed772bc5a337cefbbbaabbcaeb6539ecaf42e" +
        "abdd1091f6ff290d90b59a7338830c5d59efddd7fb1d9d52ab7d347c9a80056714c57f7639db7415e9bed9c0494dff95"

private fun input(): Argon2Input = Argon2Input(
    password = hex(PASSWORD).toByteArray(),
    salt = hex(SALT).toByteArray(),
    secret = hex(SECRET).toByteArray(),
    associatedData = hex(ASSOCIATED_DATA).toByteArray(),
)

class Argon2Test : FunSpec({
    context("the test vectors of RFC 9106 section 5 and of version 0x10 of the reference implementation") {
        withData(
            listOf(
                Argon2Vector(
                    variant = Argon2Variant.DataDependent,
                    version = VERSION_13,
                    tag = "512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb",
                ),
                Argon2Vector(
                    variant = Argon2Variant.DataIndependent,
                    version = VERSION_13,
                    tag = "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8",
                ),
                Argon2Vector(
                    variant = Argon2Variant.Hybrid,
                    version = VERSION_13,
                    tag = "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
                ),
                Argon2Vector(
                    variant = Argon2Variant.DataDependent,
                    version = VERSION_10,
                    tag = "96a9d4e5a1734092c85e29f410a45914a5dd1f5cbf08b2670da68a0285abf32b",
                ),
                Argon2Vector(
                    variant = Argon2Variant.DataIndependent,
                    version = VERSION_10,
                    tag = "87aeedd6517ab830cd9765cd8231abb2e647a5dee08f7c05e02fcb763335d0fd",
                ),
                Argon2Vector(
                    variant = Argon2Variant.Hybrid,
                    version = VERSION_10,
                    tag = "b64615f07789b66b645b67ee9ed3b377ae350b6bfcbb0fc95141ea8f322613c0",
                ),
            ),
        ) { (variant, version, tag) ->
            val parameters = Argon2Parameters(
                variant = variant,
                version = version,
                memoryKib = RFC_MEMORY_KIB,
                passes = PASSES,
                lanes = RFC_LANES,
            )
            hexOf(ByteString(Argon2(parameters).derive(input(), tag.length / 2))) shouldBe tag
        }
    }

    context("OpenSSL agrees on several address blocks, uneven memory and a tag longer than one digest") {
        withData(
            listOf(
                Argon2Vector(variant = Argon2Variant.DataDependent, version = VERSION_13, tag = LARGE_D),
                Argon2Vector(variant = Argon2Variant.DataIndependent, version = VERSION_13, tag = LARGE_I),
                Argon2Vector(variant = Argon2Variant.Hybrid, version = VERSION_13, tag = LARGE_ID),
            ),
        ) { (variant, version, tag) ->
            val parameters = Argon2Parameters(
                variant = variant,
                version = version,
                memoryKib = UNEVEN_MEMORY_KIB,
                passes = PASSES,
                lanes = UNEVEN_LANES,
            )
            val input = Argon2Input(
                password = PLAIN_PASSWORD.encodeToByteArray(),
                salt = PLAIN_SALT.encodeToByteArray(),
            )
            hexOf(ByteString(Argon2(parameters).derive(input, tag.length / 2))) shouldBe tag
        }
    }
})
