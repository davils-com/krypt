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

import com.davils.krypt.primitive.password.ForeignPasswordFormat
import com.davils.krypt.primitive.password.ForeignPasswordLimits

private const val BLOCKS_PER_KIB: Int = 8
private const val MAXIMUM_EXPONENT: Int = 30
private const val MAXIMUM_LANE_BLOCKS: Long = 131_072L

internal sealed interface ForeignHash {
    val format: ForeignPasswordFormat

    val content: ForeignSalted

    fun isWithin(limits: ForeignPasswordLimits): Boolean

    class Bcrypt(val cost: Int, override val content: ForeignSalted) : ForeignHash {
        override val format: ForeignPasswordFormat get() = ForeignPasswordFormat.Bcrypt

        override fun isWithin(limits: ForeignPasswordLimits): Boolean = cost <= limits.maximumBcryptCost
    }

    class Scrypt(
        val exponent: Int,
        val blockSize: Long,
        val parallelism: Long,
        override val content: ForeignSalted,
    ) : ForeignHash {
        override val format: ForeignPasswordFormat get() = ForeignPasswordFormat.Scrypt

        override fun isWithin(limits: ForeignPasswordLimits): Boolean {
            val isBounded = exponent <= MAXIMUM_EXPONENT &&
                blockSize <= MAXIMUM_LANE_BLOCKS &&
                parallelism <= limits.maximumParallelism &&
                blockSize * parallelism <= MAXIMUM_LANE_BLOCKS
            return isBounded && isAffordable(limits) && content.isWithin(limits)
        }

        private fun isAffordable(limits: ForeignPasswordLimits): Boolean {
            val blocks = blockSize shl exponent
            val isInMemory = blocks <= limits.maximumMemoryKib.toLong() * BLOCKS_PER_KIB
            return isInMemory && blocks * parallelism <= limits.maximumWorkKib.toLong() * BLOCKS_PER_KIB
        }
    }

    class Argon2(
        override val format: ForeignPasswordFormat,
        val variant: Argon2Variant,
        val version: Int,
        val memoryKib: Long,
        val passes: Long,
        val lanes: Long,
        override val content: ForeignSalted,
    ) : ForeignHash {
        override fun isWithin(limits: ForeignPasswordLimits): Boolean {
            val isBounded = memoryKib <= limits.maximumMemoryKib &&
                passes <= limits.maximumIterations &&
                lanes <= limits.maximumParallelism
            return isBounded && memoryKib * passes <= limits.maximumWorkKib && content.isWithin(limits)
        }
    }

    class Pbkdf2(
        val function: ForeignPbkdf2,
        val iterations: Long,
        override val content: ForeignSalted,
    ) : ForeignHash {
        override val format: ForeignPasswordFormat get() = function.format

        override fun isWithin(limits: ForeignPasswordLimits): Boolean {
            val blocks = (content.hash.size + function.hashBytes - 1) / function.hashBytes
            return iterations <= limits.maximumIterations / blocks.coerceAtLeast(1) && content.isWithin(limits)
        }
    }
}
