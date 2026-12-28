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

import com.davils.krypt.primitive.fixture.hexOf
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import kotlinx.io.bytestring.ByteString

private const val ABC_DIGEST: String =
    "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" +
        "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
private const val SELF_TEST_DIGEST: String = "c23a7800d98123bd10f506c61e29da5603d763b8bbad2e737f5e765a7bccd475"
private const val SELF_TEST_BYTES: Int = 32
private const val FULL_BYTES: Int = 64
private const val BLOCK_BYTES: Int = 128
private const val SEED_FACTOR: Int = 0xDEAD4BAD.toInt()
private const val HIGH_BYTE: Int = 24
private val DIGEST_SIZES: List<Int> = listOf(20, 32, 48, 64)
private val INPUT_SIZES: List<Int> = listOf(0, 3, 128, 129, 255, 1024)

private fun sequenceOf(size: Int, seed: Int): ByteArray {
    var previous = SEED_FACTOR * seed
    var current = 1
    return ByteArray(size) {
        val next = previous + current
        previous = current
        current = next
        (next ushr HIGH_BYTE).toByte()
    }
}

private fun digestOf(size: Int, input: ByteArray): ByteArray {
    val digest = Blake2b(size)
    digest.update(input)
    return digest.finish()
}

private fun keyedDigestOf(size: Int, input: ByteArray): ByteArray {
    val digest = Blake2b(digestBytes = size, keyBytes = size)
    digest.update(sequenceOf(size = size, seed = size).copyOf(BLOCK_BYTES))
    digest.update(input)
    return digest.finish()
}

class Blake2bTest : FunSpec({
    test("the example of RFC 7693 appendix A") {
        hexOf(ByteString(digestOf(size = FULL_BYTES, input = "abc".encodeToByteArray()))) shouldBe ABC_DIGEST
    }

    test("the self-test of RFC 7693 appendix E over 48 digests of every length, with and without a key") {
        val all = Blake2b(SELF_TEST_BYTES)
        DIGEST_SIZES.forEach { size ->
            INPUT_SIZES.forEach { length ->
                val input = sequenceOf(size = length, seed = length)
                all.update(digestOf(size = size, input = input))
                all.update(keyedDigestOf(size = size, input = input))
            }
        }
        hexOf(ByteString(all.finish())) shouldBe SELF_TEST_DIGEST
    }

    test("a digest does not depend on how its input is split") {
        val input = sequenceOf(size = 300, seed = 7)
        val split = Blake2b(FULL_BYTES)
        input.forEach { byte -> split.update(byteArrayOf(byte)) }
        split.finish() shouldBe digestOf(size = FULL_BYTES, input = input)
    }
})
