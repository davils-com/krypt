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

private const val DOUBLE_ROUNDS: Int = 4
private const val ROW: Int = 4
private const val SECOND: Int = ROW
private const val THIRD: Int = 2 * ROW
private const val FOURTH: Int = 3 * ROW
private const val LAST: Int = ROW - 1
private const val FIRST_ROTATION: Int = 7
private const val SECOND_ROTATION: Int = 9
private const val THIRD_ROTATION: Int = 13
private const val FOURTH_ROTATION: Int = 18

internal class Salsa20 {
    private val work = IntArray(WORDS)

    fun apply(block: IntArray) {
        block.copyInto(work)
        repeat(DOUBLE_ROUNDS) {
            mix(a = 0, b = SECOND, c = THIRD, d = FOURTH)
            mix(a = SECOND + 1, b = THIRD + 1, c = FOURTH + 1, d = 1)
            mix(a = THIRD + 2, b = FOURTH + 2, c = 2, d = SECOND + 2)
            mix(a = FOURTH + LAST, b = LAST, c = SECOND + LAST, d = THIRD + LAST)
            mix(a = 0, b = 1, c = 2, d = LAST)
            mix(a = SECOND + 1, b = SECOND + 2, c = SECOND + LAST, d = SECOND)
            mix(a = THIRD + 2, b = THIRD + LAST, c = THIRD, d = THIRD + 1)
            mix(a = FOURTH + LAST, b = FOURTH, c = FOURTH + 1, d = FOURTH + 2)
        }
        for (index in 0 until WORDS) block[index] += work[index]
    }

    fun wipe() {
        work.fill(0)
    }

    private fun mix(a: Int, b: Int, c: Int, d: Int) {
        var first = work[a]
        var second = work[b]
        var third = work[c]
        var fourth = work[d]
        second = second xor (first + fourth).rotateLeft(FIRST_ROTATION)
        third = third xor (second + first).rotateLeft(SECOND_ROTATION)
        fourth = fourth xor (third + second).rotateLeft(THIRD_ROTATION)
        first = first xor (fourth + third).rotateLeft(FOURTH_ROTATION)
        work[a] = first
        work[b] = second
        work[c] = third
        work[d] = fourth
    }

    companion object {
        const val WORDS: Int = 16
    }
}
