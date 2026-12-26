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

private const val SEED_BYTES: Int = 64
private const val HALF_BYTES: Int = 32
private const val BLOCK_BYTES: Int = Argon2Block.WORDS * Long.SIZE_BYTES
private const val PAUSE_BLOCKS: Int = 1_024

internal class Argon2(private val parameters: Argon2Parameters) {
    private val layout = Argon2Layout(memoryKib = parameters.memoryKib, lanes = parameters.lanes)
    private val compression = Argon2Block()
    private val addresses = Argon2Addresses(compression = compression, parameters = parameters, layout = layout)
    private val checkpoint = Checkpoint(PAUSE_BLOCKS)
    private val memory = LongArray(layout.blocks * Argon2Block.WORDS)

    suspend fun derive(input: Argon2Input, length: Int): ByteArray {
        try {
            initialize(seedOf(input, length))
            for (pass in 0 until parameters.passes) fillPass(pass)
            return finish(length)
        } finally {
            memory.fill(0L)
            compression.wipe()
        }
    }

    private fun seedOf(input: Argon2Input, length: Int): ByteArray {
        val digest = Blake2b(SEED_BYTES)
        val numbers = listOf(
            parameters.lanes,
            length,
            parameters.memoryKib,
            parameters.passes,
            parameters.version,
            parameters.variant.type,
        )
        numbers.forEach { number -> digest.update(LittleEndian.bytesOf(number)) }
        input.parts.forEach { part ->
            digest.update(LittleEndian.bytesOf(part.size))
            digest.update(part)
        }
        return digest.finish()
    }

    private fun initialize(seed: ByteArray) {
        for (lane in 0 until layout.lanes) {
            for (index in 0..1) {
                val suffix = LittleEndian.bytesOf(index) + LittleEndian.bytesOf(lane)
                val block = stretch(length = BLOCK_BYTES, seed, suffix)
                load(block = block, at = (lane * layout.laneBlocks + index) * Argon2Block.WORDS)
                block.fill(0)
            }
        }
        seed.fill(0)
    }

    private fun load(block: ByteArray, at: Int) {
        for (index in 0 until Argon2Block.WORDS) {
            memory[at + index] = LittleEndian.long(bytes = block, at = index * Long.SIZE_BYTES)
        }
    }

    private suspend fun fillPass(pass: Int) {
        for (slice in 0 until Argon2Layout.SLICES) {
            for (lane in 0 until layout.lanes) {
                fillSegment(Argon2Segment(layout = layout, pass = pass, slice = slice, lane = lane))
            }
        }
    }

    private suspend fun fillSegment(segment: Argon2Segment) {
        val isIndependent = parameters.variant.isIndependent(pass = segment.pass, slice = segment.slice)
        val isKept = segment.pass > 0 && parameters.version == Argon2Parameters.VERSION_13
        val keptMask = -isKept.compareTo(false).toLong()
        if (isIndependent) addresses.begin(segment)
        var from = segment.firstIndex
        while (from < layout.segmentBlocks) {
            val until = minOf(a = from + PAUSE_BLOCKS, b = layout.segmentBlocks)
            for (index in from until until) {
                val previous = segment.previousOf(index) * Argon2Block.WORDS
                val random = when (isIndependent) {
                    true -> addresses.at(index)
                    false -> memory[previous]
                }
                compression.compress(
                    memory = memory,
                    left = previous,
                    right = segment.referenceOf(index = index, random = random) * Argon2Block.WORDS,
                    target = segment.blockAt(index) * Argon2Block.WORDS,
                    keptMask = keptMask,
                )
            }
            checkpoint.advance(until - from)
            from = until
        }
    }

    private fun finish(length: Int): ByteArray {
        val block = ByteArray(BLOCK_BYTES)
        for (index in 0 until Argon2Block.WORDS) {
            var word = 0L
            for (lane in 1..layout.lanes) {
                word = word xor memory[(lane * layout.laneBlocks - 1) * Argon2Block.WORDS + index]
            }
            LittleEndian.put(value = word, bytes = block, at = index * Long.SIZE_BYTES)
        }
        val tag = stretch(length = length, block)
        block.fill(0)
        return tag
    }

    private fun stretch(length: Int, vararg parts: ByteArray): ByteArray {
        val output = ByteArray(length)
        var digest = digestOf(length = length, LittleEndian.bytesOf(length), *parts)
        var written = 0
        while (length - written > SEED_BYTES) {
            digest.copyInto(destination = output, destinationOffset = written, startIndex = 0, endIndex = HALF_BYTES)
            written += HALF_BYTES
            val next = digestOf(length = length - written, digest)
            digest.fill(0)
            digest = next
        }
        digest.copyInto(destination = output, destinationOffset = written)
        digest.fill(0)
        return output
    }

    private fun digestOf(length: Int, vararg parts: ByteArray): ByteArray {
        val digest = Blake2b(minOf(a = length, b = SEED_BYTES))
        parts.forEach { part -> digest.update(part) }
        return digest.finish()
    }
}
