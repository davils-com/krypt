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

private const val BYTE_BITS: Int = 8
private const val BYTE_MASK: Int = 0xFF
private const val LOW_MASK: Long = 0xFFFFFFFFL
private const val SUBKEYS: Int = 18
private const val ROUNDS: Int = 16
private const val BOX_WORDS: Int = 256
private const val THIRD_BOX: Int = 2 * BOX_WORDS
private const val FOURTH_BOX: Int = 3 * BOX_WORDS
private const val FIRST_SHIFT: Int = 24
private const val SECOND_SHIFT: Int = 16
private const val SALT_WORDS: Int = 4
private const val TEXT_WORDS: Int = 6
private const val TEXT_REPETITIONS: Int = 64
private const val HASH_BYTES: Int = 23
private const val PAUSE_ROUNDS: Int = 32
private const val TEXT: String = "OrpheanBeholderScryDoubt"

internal class Bcrypt {
    private val subkeys = BlowfishTables.subkeys()
    private val boxes = BlowfishTables.boxes()

    suspend fun derive(password: ByteArray, salt: ByteArray, cost: Int): ByteArray {
        val terminated = password.copyOf(password.size + 1)
        val key = wordsOf(bytes = terminated, count = SUBKEYS)
        terminated.fill(0)
        try {
            schedule(key = key, salt = salt, cost = cost)
            return encryptText()
        } finally {
            key.fill(0)
            subkeys.fill(0)
            boxes.fill(0)
        }
    }

    private suspend fun schedule(key: IntArray, salt: ByteArray, cost: Int) {
        val saltWords = wordsOf(bytes = salt, count = SALT_WORDS)
        val saltKey = wordsOf(bytes = salt, count = SUBKEYS)
        val zeros = IntArray(SALT_WORDS)
        val checkpoint = Checkpoint(PAUSE_ROUNDS)
        expand(key = key, salt = saltWords)
        var remaining = 1L shl cost
        while (remaining > 0) {
            expand(key = key, salt = zeros)
            expand(key = saltKey, salt = zeros)
            checkpoint.advance(1)
            remaining -= 1
        }
    }

    private fun expand(key: IntArray, salt: IntArray) {
        for (index in 0 until SUBKEYS) subkeys[index] = subkeys[index] xor key[index]
        val chained = chain(target = subkeys, start = 0L, salt = salt, phase = 0)
        chain(target = boxes, start = chained, salt = salt, phase = 1)
    }

    private fun chain(target: IntArray, start: Long, salt: IntArray, phase: Int): Long {
        var block = start
        repeat(target.size / 2) { pair ->
            val index = 2 * pair
            val at = 2 * (pair + phase and 1)
            block = encipher(block xor pack(high = salt[at], low = salt[at + 1]))
            target[index] = (block ushr Int.SIZE_BITS).toInt()
            target[index + 1] = block.toInt()
        }
        return block
    }

    private fun encipher(block: Long): Long {
        var left = (block ushr Int.SIZE_BITS).toInt() xor subkeys[0]
        var right = block.toInt()
        for (round in 1..ROUNDS step 2) {
            right = right xor feistel(left) xor subkeys[round]
            left = left xor feistel(right) xor subkeys[round + 1]
        }
        return pack(high = right xor subkeys[ROUNDS + 1], low = left)
    }

    private fun feistel(half: Int): Int {
        val first = boxes[half ushr FIRST_SHIFT]
        val second = boxes[BOX_WORDS + (half ushr SECOND_SHIFT and BYTE_MASK)]
        val third = boxes[THIRD_BOX + (half ushr BYTE_BITS and BYTE_MASK)]
        val fourth = boxes[FOURTH_BOX + (half and BYTE_MASK)]
        return (first + second xor third) + fourth
    }

    private fun encryptText(): ByteArray {
        val text = wordsOf(bytes = TEXT.encodeToByteArray(), count = TEXT_WORDS)
        repeat(TEXT_WORDS / 2) { pair ->
            val index = 2 * pair
            var block = pack(high = text[index], low = text[index + 1])
            repeat(TEXT_REPETITIONS) { block = encipher(block) }
            text[index] = (block ushr Int.SIZE_BITS).toInt()
            text[index + 1] = block.toInt()
        }
        val hash = ByteArray(HASH_BYTES) { index ->
            val shift = FIRST_SHIFT - index % Int.SIZE_BYTES * BYTE_BITS
            (text[index / Int.SIZE_BYTES] ushr shift).toByte()
        }
        text.fill(0)
        return hash
    }

    private fun wordsOf(bytes: ByteArray, count: Int): IntArray = IntArray(count) { index ->
        var word = 0
        for (offset in 0 until Int.SIZE_BYTES) {
            val byte = bytes[(index * Int.SIZE_BYTES + offset) % bytes.size].toInt()
            word = (word shl BYTE_BITS) or (byte and BYTE_MASK)
        }
        word
    }

    private fun pack(high: Int, low: Int): Long = (high.toLong() shl Int.SIZE_BITS) or (low.toLong() and LOW_MASK)
}
