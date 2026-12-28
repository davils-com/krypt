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

private const val STATE_WORDS: Int = 8
private const val BLOCK_WORDS: Int = 16
private const val BLOCK_BYTES: Int = 128
private const val PARAMETERS: Int = 0x01010000
private const val KEY_SHIFT: Int = 8
private const val COUNTER: Int = 12
private const val FINAL: Int = 14
private const val ROUNDS: Int = 12
private const val HEX_RADIX: Int = 16
private const val ROW: Int = 4
private const val SECOND: Int = ROW
private const val THIRD: Int = 2 * ROW
private const val FOURTH: Int = 3 * ROW
private const val LAST: Int = ROW - 1
private const val DIAGONALS: Int = 8
private const val FIRST_ROTATION: Int = 32
private const val SECOND_ROTATION: Int = 24
private const val THIRD_ROTATION: Int = 16
private const val FOURTH_ROTATION: Int = 63

internal class Blake2b(private val digestBytes: Int, keyBytes: Int = 0) {
    private val state = INITIAL.copyOf()
    private val work = LongArray(BLOCK_WORDS)
    private val message = LongArray(BLOCK_WORDS)
    private val block = ByteArray(BLOCK_BYTES)
    private var filled = 0
    private var total = 0L

    init {
        val parameters = PARAMETERS or (keyBytes shl KEY_SHIFT) or digestBytes
        state[0] = state[0] xor parameters.toLong()
    }

    fun update(bytes: ByteArray) {
        var offset = 0
        while (offset < bytes.size) {
            if (filled == BLOCK_BYTES) compress(finalMask = 0L)
            val count = minOf(a = BLOCK_BYTES - filled, b = bytes.size - offset)
            val end = offset + count
            bytes.copyInto(destination = block, destinationOffset = filled, startIndex = offset, endIndex = end)
            filled += count
            offset = end
        }
    }

    fun finish(): ByteArray {
        block.fill(element = 0, fromIndex = filled)
        compress(finalMask = -1L)
        val full = ByteArray(STATE_WORDS * Long.SIZE_BYTES)
        for (index in state.indices) {
            LittleEndian.put(value = state[index], bytes = full, at = index * Long.SIZE_BYTES)
        }
        val digest = full.copyOf(digestBytes)
        full.fill(0)
        wipe()
        return digest
    }

    private fun wipe() {
        state.fill(0L)
        work.fill(0L)
        message.fill(0L)
        block.fill(0)
    }

    private fun compress(finalMask: Long) {
        total += filled
        filled = 0
        for (index in message.indices) {
            message[index] = LittleEndian.long(bytes = block, at = index * Long.SIZE_BYTES)
        }
        state.copyInto(work)
        INITIAL.copyInto(destination = work, destinationOffset = STATE_WORDS)
        work[COUNTER] = work[COUNTER] xor total
        work[FINAL] = work[FINAL] xor finalMask
        for (round in 0 until ROUNDS) mixRound(round % SCHEDULES.size)
        for (index in state.indices) {
            state[index] = state[index] xor work[index] xor work[index + STATE_WORDS]
        }
    }

    private fun mixRound(round: Int) {
        val schedule = SCHEDULES[round]
        for (column in 0 until ROW) {
            val first = message[schedule[2 * column]]
            val second = message[schedule[2 * column + 1]]
            mix(column = column, shift = 0, first = first, second = second)
        }
        for (column in 0 until ROW) {
            val first = message[schedule[DIAGONALS + 2 * column]]
            val second = message[schedule[DIAGONALS + 2 * column + 1]]
            mix(column = column, shift = 1, first = first, second = second)
        }
    }

    private fun mix(column: Int, shift: Int, first: Long, second: Long) {
        val b = SECOND + (column + shift and LAST)
        val c = THIRD + (column + 2 * shift and LAST)
        val d = FOURTH + (column + LAST * shift and LAST)
        work[column] = work[column] + work[b] + first
        work[d] = (work[d] xor work[column]).rotateRight(FIRST_ROTATION)
        work[c] += work[d]
        work[b] = (work[b] xor work[c]).rotateRight(SECOND_ROTATION)
        work[column] = work[column] + work[b] + second
        work[d] = (work[d] xor work[column]).rotateRight(THIRD_ROTATION)
        work[c] += work[d]
        work[b] = (work[b] xor work[c]).rotateRight(FOURTH_ROTATION)
    }

    private companion object {
        val INITIAL: LongArray = longsOf(
            "6a09e667f3bcc908",
            "bb67ae8584caa73b",
            "3c6ef372fe94f82b",
            "a54ff53a5f1d36f1",
            "510e527fade682d1",
            "9b05688c2b3e6c1f",
            "1f83d9abfb41bd6b",
            "5be0cd19137e2179",
        )

        val SCHEDULES: List<IntArray> = listOf(
            "0123456789abcdef",
            "ea489fd61c02b753",
            "b8c052fdae367194",
            "7931dcbe265a40f8",
            "905724afe1bc683d",
            "2c6a0b834d75fe19",
            "c51fed4a0763928b",
            "db7ec13950f4862a",
            "6fe9b308c2d714a5",
            "a2847615fb9e3cd0",
        ).map { digits -> IntArray(BLOCK_WORDS) { index -> digits[index].digitToInt(HEX_RADIX) } }

        fun longsOf(vararg words: String): LongArray = LongArray(words.size) { index ->
            val word = words[index].toULong(HEX_RADIX)
            word.toLong()
        }
    }
}
