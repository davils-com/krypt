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
import io.kotest.matchers.shouldBe
import kotlinx.io.bytestring.ByteString

private const val SALSA_INPUT: String =
    "7e879a214f3ec9867ca940e641718f26baee555b8c61c1b50df846116dcd3b1d" +
        "ee24f319df9b3d8514121e4b5ac5aa3276021d2909c74829edebc68db8b8c25e"
private const val SALSA_OUTPUT: String =
    "a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29" +
        "b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81"
private const val BLOCK_INPUT: String =
    "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad" +
        "89f68f4811d1e87bcc3bd7400a9ffd29094f0184639574f39ae5a1315217bcd7" +
        "894991447213bb226c25b54da86370fbcd984380374666bb8ffcb5bf40c254b0" +
        "67d27c51ce4ad5fed829c90b505a571b7f4d1cad6a523cda770e67bceaaf7e89"
private const val BLOCK_OUTPUT: String =
    "a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29" +
        "b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81" +
        "20edc975323881a80540f64c162dcd3c21077cfe5f8d5fe2b1a4168f953678b7" +
        "7d3b3d803b60e4ab920996e59b4d53b65d2a225877d5edf5842cb9f14eefe425"
private const val MIX_OUTPUT: String =
    "79ccc193629debca047f0b70604bf6b62ce3dd4a9626e355fafc6198e6ea2b46" +
        "d58413673b99b029d665c357601fb426a0b2f4bba200ee9f0a43d19b571a9c71" +
        "ef1142e65d5a266fddca832ce59faa7cac0b9cf1be2bffca300d01ee387619c4" +
        "ae12fd4438f203a0e4e1c47ec314861f4e9087cb33396a6873e8f9d2539a4b8e"
private const val COST: Int = 16

private fun words(text: String): IntArray {
    val bytes = hex(text).toByteArray()
    return IntArray(bytes.size / Int.SIZE_BYTES) { index ->
        LittleEndian.int(bytes = bytes, at = index * Int.SIZE_BYTES)
    }
}

class ScryptTest : FunSpec({
    test("the Salsa20/8 core of RFC 7914 section 8") {
        val block = words(SALSA_INPUT)
        Salsa20().apply(block)
        block shouldBe words(SALSA_OUTPUT)
    }

    test("scryptBlockMix of RFC 7914 section 9") {
        val source = words(BLOCK_INPUT)
        val target = IntArray(source.size)
        ScryptBlock(blockSize = 1).mix(source = source, target = target)
        target shouldBe words(BLOCK_OUTPUT)
    }

    test("scryptROMix of RFC 7914 section 10, twice with one table") {
        val scrypt = Scrypt(cost = COST, blockSize = 1)
        val bytes = hex(BLOCK_INPUT + BLOCK_INPUT).toByteArray()
        scrypt.mix(bytes = bytes, at = 0)
        scrypt.mix(bytes = bytes, at = Scrypt.BLOCK_BYTES)
        scrypt.wipe()
        hexOf(ByteString(bytes)) shouldBe MIX_OUTPUT + MIX_OUTPUT
    }
})
