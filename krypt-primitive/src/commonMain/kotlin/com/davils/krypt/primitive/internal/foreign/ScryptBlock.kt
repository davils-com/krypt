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

internal class ScryptBlock(private val blockSize: Int) {
    private val salsa = Salsa20()
    private val work = IntArray(Salsa20.WORDS)

    fun mix(source: IntArray, target: IntArray) {
        source.copyInto(destination = work, startIndex = source.size - Salsa20.WORDS)
        for (index in 0 until 2 * blockSize) {
            val from = index * Salsa20.WORDS
            for (word in 0 until Salsa20.WORDS) work[word] = work[word] xor source[from + word]
            salsa.apply(work)
            val to = index / 2 + index % 2 * blockSize
            work.copyInto(destination = target, destinationOffset = to * Salsa20.WORDS)
        }
    }

    fun wipe() {
        salsa.wipe()
        work.fill(0)
    }
}
