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

private const val LOW_MASK: Long = 0xFFFFFFFFL

internal class Argon2Segment(private val layout: Argon2Layout, val pass: Int, val slice: Int, val lane: Int) {
    private val isFirstPass = pass == 0

    private val start = slice * layout.segmentBlocks

    val firstIndex: Int = 2 * (isFirstPass && slice == 0).compareTo(false)

    fun blockAt(index: Int): Int = lane * layout.laneBlocks + start + index

    fun previousOf(index: Int): Int =
        lane * layout.laneBlocks + (start + index + layout.laneBlocks - 1) % layout.laneBlocks

    fun referenceOf(index: Int, random: Long): Int {
        val target = when (isFirstPass && slice == 0) {
            true -> lane
            false -> ((random ushr Int.SIZE_BITS) % layout.lanes).toInt()
        }
        val finished = when (isFirstPass) {
            true -> start
            false -> layout.laneBlocks - layout.segmentBlocks
        }
        val pending = when (target == lane) {
            true -> index - 1
            false -> -(index == 0).compareTo(false)
        }
        val offset = relativeOf(area = finished + pending, random = random and LOW_MASK)
        return target * layout.laneBlocks + (oldest() + offset) % layout.laneBlocks
    }

    private fun oldest(): Int = when (isFirstPass) {
        true -> 0
        false -> start + layout.segmentBlocks
    }

    private fun relativeOf(area: Int, random: Long): Int {
        val square = random * random ushr Int.SIZE_BITS
        val distance = area * square ushr Int.SIZE_BITS
        return area - 1 - distance.toInt()
    }
}
