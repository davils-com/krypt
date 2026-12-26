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

private const val PAIR: Int = 2
private const val ROW_WORDS: Int = 16
private const val LOW_MASK: Long = 0xFFFFFFFFL
private const val FIRST_ROTATION: Int = 32
private const val SECOND_ROTATION: Int = 24
private const val THIRD_ROTATION: Int = 16
private const val FOURTH_ROTATION: Int = 63

internal class Argon2Block {
    private val work = LongArray(WORDS)
    private val base = LongArray(WORDS)

    fun compress(memory: LongArray, left: Int, right: Int, target: Int, keptMask: Long) {
        for (index in 0 until WORDS) {
            val value = memory[left + index] xor memory[right + index]
            work[index] = value
            base[index] = value xor (memory[target + index] and keptMask)
        }
        repeat(WORDS / ROW_WORDS) { row -> permute(at = row * ROW_WORDS, pair = PAIR) }
        repeat(ROW_WORDS / PAIR) { column -> permute(at = column * PAIR, pair = ROW_WORDS) }
        for (index in 0 until WORDS) memory[target + index] = base[index] xor work[index]
    }

    fun wipe() {
        work.fill(0L)
        base.fill(0L)
    }

    private fun permute(at: Int, pair: Int) {
        val second = at + 2 * pair
        val third = second + 2 * pair
        val fourth = third + 2 * pair
        val last = pair + 1
        mix(a = at, b = second, c = third, d = fourth)
        mix(a = at + 1, b = second + 1, c = third + 1, d = fourth + 1)
        mix(a = at + pair, b = second + pair, c = third + pair, d = fourth + pair)
        mix(a = at + last, b = second + last, c = third + last, d = fourth + last)
        mix(a = at, b = second + 1, c = third + pair, d = fourth + last)
        mix(a = at + 1, b = second + pair, c = third + last, d = fourth)
        mix(a = at + pair, b = second + last, c = third, d = fourth + 1)
        mix(a = at + last, b = second, c = third + 1, d = fourth + pair)
    }

    private fun mix(a: Int, b: Int, c: Int, d: Int) {
        var first = work[a]
        var second = work[b]
        var third = work[c]
        var fourth = work[d]
        first = multiplyAdd(first = first, second = second)
        fourth = (fourth xor first).rotateRight(FIRST_ROTATION)
        third = multiplyAdd(first = third, second = fourth)
        second = (second xor third).rotateRight(SECOND_ROTATION)
        first = multiplyAdd(first = first, second = second)
        fourth = (fourth xor first).rotateRight(THIRD_ROTATION)
        third = multiplyAdd(first = third, second = fourth)
        second = (second xor third).rotateRight(FOURTH_ROTATION)
        work[a] = first
        work[b] = second
        work[c] = third
        work[d] = fourth
    }

    private fun multiplyAdd(first: Long, second: Long): Long =
        first + second + 2 * (first and LOW_MASK) * (second and LOW_MASK)

    companion object {
        const val WORDS: Int = 128
    }
}
