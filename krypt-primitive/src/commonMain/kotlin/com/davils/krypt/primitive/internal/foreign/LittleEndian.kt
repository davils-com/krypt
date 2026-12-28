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
private const val WORD_MASK: Long = 0xFFFFFFFFL

internal object LittleEndian {
    fun int(bytes: ByteArray, at: Int): Int {
        var value = 0
        for (index in Int.SIZE_BYTES - 1 downTo 0) {
            value = (value shl BYTE_BITS) or (bytes[at + index].toInt() and BYTE_MASK)
        }
        return value
    }

    fun long(bytes: ByteArray, at: Int): Long {
        val low = int(bytes = bytes, at = at).toLong() and WORD_MASK
        val high = int(bytes = bytes, at = at + Int.SIZE_BYTES).toLong()
        return (high shl Int.SIZE_BITS) or low
    }

    fun put(value: Int, bytes: ByteArray, at: Int) {
        for (index in 0 until Int.SIZE_BYTES) bytes[at + index] = (value ushr index * BYTE_BITS).toByte()
    }

    fun put(value: Long, bytes: ByteArray, at: Int) {
        put(value = value.toInt(), bytes = bytes, at = at)
        put(value = (value ushr Int.SIZE_BITS).toInt(), bytes = bytes, at = at + Int.SIZE_BYTES)
    }

    fun bytesOf(value: Int): ByteArray {
        val bytes = ByteArray(Int.SIZE_BYTES)
        put(value = value, bytes = bytes, at = 0)
        return bytes
    }
}
