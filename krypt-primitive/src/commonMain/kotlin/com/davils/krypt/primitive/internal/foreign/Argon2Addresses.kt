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

private const val INPUT: Int = Argon2Block.WORDS
private const val ADDRESSES: Int = 2 * Argon2Block.WORDS
private const val AREAS: Int = 3

internal class Argon2Addresses(
    private val compression: Argon2Block,
    private val parameters: Argon2Parameters,
    private val layout: Argon2Layout,
) {
    private val memory = LongArray(AREAS * Argon2Block.WORDS)
    private var counter = INPUT

    fun begin(segment: Argon2Segment) {
        val header = listOf(
            segment.pass,
            segment.lane,
            segment.slice,
            layout.blocks,
            parameters.passes,
            parameters.variant.type,
            0,
        )
        header.forEachIndexed { index, value -> memory[INPUT + index] = value.toLong() }
        counter = INPUT + header.lastIndex
        if (segment.firstIndex > 0) next()
    }

    fun at(index: Int): Long {
        val position = index % Argon2Block.WORDS
        if (position == 0) next()
        return memory[ADDRESSES + position]
    }

    private fun next() {
        memory[counter] += 1L
        compression.compress(memory = memory, left = 0, right = INPUT, target = ADDRESSES, keptMask = 0L)
        compression.compress(memory = memory, left = 0, right = ADDRESSES, target = ADDRESSES, keptMask = 0L)
    }
}
