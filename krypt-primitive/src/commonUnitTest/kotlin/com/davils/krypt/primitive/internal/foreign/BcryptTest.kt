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

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.primitive.fixture.hex
import com.davils.krypt.primitive.password.ForeignPasswordLimits
import io.kotest.core.spec.style.FunSpec
import io.kotest.datatest.withData
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeInstanceOf

private const val WHOLE_KEY: Int = 72
private const val IGNORED_BYTES: Int = 9
private const val PAIRS: Int = 36
private const val TRIPLES: Int = 24
private const val BYTE_FF_A3: String = "ffffa3"

private suspend fun derive(password: ByteArray, encoded: String): Pair<ByteArray, ByteArray> {
    val hash = ForeignHashes.read(encoded = encoded, limits = ForeignPasswordLimits.Default).getOrNull()
    val bcrypt = hash.shouldBeInstanceOf<ForeignHash.Bcrypt>()
    val derived = Bcrypt().derive(password = password, salt = bcrypt.content.salt, cost = bcrypt.cost)
    return derived to bcrypt.content.hash
}

class BcryptTest : FunSpec({
    context("the 8-bit test vectors of crypt_blowfish") {
        withData(
            listOf(
                BYTE_FF_A3 to $$"$2y$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e",
                BYTE_FF_A3 to $$"$2b$05$/OK.fbVrR/bpIqNJ5ianF.CE5elHaaO4EbggVDjb8P19RukzXSM3e",
                "a3" to $$"$2y$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq",
                "a3" to $$"$2a$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq",
                "a3" to $$"$2b$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq",
                "ffa33334ffffffa3333435" to $$"$2y$05$/OK.fbVrR/bpIqNJ5ianF.o./n25XVfn6oAPaUvHe.Csk4zRfsYPi",
                "ffa3333435" to $$"$2y$05$/OK.fbVrR/bpIqNJ5ianF.nRht2l/HRhr6zmCp9vYUvvsqynflf9e",
                "ffa3333435" to $$"$2a$05$/OK.fbVrR/bpIqNJ5ianF.nRht2l/HRhr6zmCp9vYUvvsqynflf9e",
                "a36162" to $$"$2a$05$/OK.fbVrR/bpIqNJ5ianF.6IflQkJytoRVc1yuaNtHfiuq.FRlSIS",
                "a36162" to $$"$2y$05$/OK.fbVrR/bpIqNJ5ianF.6IflQkJytoRVc1yuaNtHfiuq.FRlSIS",
                "aa".repeat(WHOLE_KEY) to $$"$2a$05$/OK.fbVrR/bpIqNJ5ianF.swQOIzjOiJ9GHEPuhEkvqrUyvWhEMx6",
                "aa".repeat(WHOLE_KEY + IGNORED_BYTES) to
                    $$"$2a$05$/OK.fbVrR/bpIqNJ5ianF.swQOIzjOiJ9GHEPuhEkvqrUyvWhEMx6",
                "aa55".repeat(PAIRS) to $$"$2a$05$/OK.fbVrR/bpIqNJ5ianF.R9xrDjiycxMbQE2bp.vgqlYpW5wx2yy",
                "55aaff".repeat(TRIPLES) to $$"$2a$05$/OK.fbVrR/bpIqNJ5ianF.9tQZzcJfm3uj2NvJ/n5xkhpqLrMpWCe",
            ),
        ) { (password, encoded) ->
            val (derived, expected) = derive(hex(password).toByteArray(), encoded)
            derived shouldBe expected
        }
    }

    test("the hashes of the sign extension defect and of its countermeasure are not reproduced") {
        listOf(
            $$"$2a$05$/OK.fbVrR/bpIqNJ5ianF.nqd1wy.pTMdcvrRWxyiGL2eMz.2a85.",
            $$"$2a$05$/OK.fbVrR/bpIqNJ5ianF.Sa7shbm4.OzKpvFnX1pQLmQW96oUlCq",
        ).forEach { encoded ->
            val (derived, expected) = derive(hex(BYTE_FF_A3).toByteArray(), encoded)
            derived shouldNotBe expected
        }
    }
})
