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

private const val PAUSE_WORDS: Int = 262_144

internal class Scrypt(private val cost: Int, blockSize: Int) {
    private val words = 2 * blockSize * Salsa20.WORDS
    private val block = ScryptBlock(blockSize)
    private val checkpoint = Checkpoint(PAUSE_WORDS)
    private val table = IntArray(cost * words)
    private val lane = IntArray(words)
    private val spare = IntArray(words)

    suspend fun mix(bytes: ByteArray, at: Int) {
        for (index in lane.indices) {
            lane[index] = LittleEndian.int(bytes = bytes, at = at + index * Int.SIZE_BYTES)
        }
        fill()
        blend()
        for (index in lane.indices) {
            LittleEndian.put(value = lane[index], bytes = bytes, at = at + index * Int.SIZE_BYTES)
        }
    }

    fun wipe() {
        table.fill(0)
        lane.fill(0)
        spare.fill(0)
        block.wipe()
    }

    private suspend fun fill() {
        repeat(cost / 2) { pair ->
            val at = 2 * pair * words
            lane.copyInto(destination = table, destinationOffset = at)
            block.mix(source = lane, target = spare)
            spare.copyInto(destination = table, destinationOffset = at + words)
            block.mix(source = spare, target = lane)
            checkpoint.advance(2 * words)
        }
    }

    private suspend fun blend() {
        repeat(cost / 2) {
            absorb(lane)
            block.mix(source = lane, target = spare)
            absorb(spare)
            block.mix(source = spare, target = lane)
            checkpoint.advance(2 * words)
        }
    }

    private fun absorb(target: IntArray) {
        val from = (target[words - Salsa20.WORDS] and cost - 1) * words
        for (word in 0 until words) target[word] = target[word] xor table[from + word]
    }

    companion object {
        const val BLOCK_BYTES: Int = 128
    }
}
