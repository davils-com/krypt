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

package com.davils.krypt.primitive.password

import com.davils.kore.core.validation.Validatable
import com.davils.kore.core.validation.ValidationScope
import com.davils.kore.core.validation.inRange
import com.davils.kore.core.validation.validateOrThrow

private const val SUBJECT: String = "limits"
private const val DEFAULT_MAXIMUM_ENCODED_LENGTH: Int = 512
private const val DEFAULT_MAXIMUM_PASSWORD_LENGTH: Int = 4_096
private const val DEFAULT_MAXIMUM_MEMORY_KIB: Int = 128 * 1_024
private const val DEFAULT_MAXIMUM_WORK_KIB: Int = 1_024 * 1_024
private const val DEFAULT_MAXIMUM_BCRYPT_COST: Int = 15
private const val DEFAULT_MAXIMUM_ITERATIONS: Int = 5_000_000
private const val DEFAULT_MAXIMUM_PARALLELISM: Int = 16
private const val DEFAULT_MINIMUM_SALT: Int = 8
private const val DEFAULT_MAXIMUM_SALT: Int = 64
private const val DEFAULT_MAXIMUM_HASH: Int = 128

/**
 * The bounds a [ForeignPasswordVerifier] keeps, so that a hash from an untrusted export cannot demand unbounded memory
 * or work. Every bound is checked before anything is allocated or computed.
 *
 * The defaults accept what common systems write. One check then takes at most [maximumMemoryKib] and some seconds of
 * one thread; a service that checks many passwords at once bounds their number itself.
 *
 * @property maximumEncodedLength the longest encoded hash in characters, from 1 to [HARD_MAXIMUM_ENCODED_LENGTH]; 512
 *   by default.
 * @property maximumPasswordLength the longest password in UTF-16 code units, from 1 to
 *   [HARD_MAXIMUM_PASSWORD_LENGTH]; 4,096 by default.
 * @property maximumMemoryKib the most memory of scrypt (`N * r / 8`) and Argon2 (`m`) in KiB, from 1 to
 *   [HARD_MAXIMUM_MEMORY_KIB]; 128 MiB by default. Buffers of at most 48 MiB in total come on top, for ordinary
 *   parameters some KiB.
 * @property maximumWorkKib the most memory scrypt and Argon2 fill in all lanes and passes together, `N * r * p / 8`
 *   and `m * t` in KiB, from 1 to [HARD_MAXIMUM_WORK_KIB]; 1 GiB by default.
 * @property maximumBcryptCost the highest cost of bcrypt, from 4 to [HARD_MAXIMUM_BCRYPT_COST]; 15 by default.
 * @property maximumIterations the most iterations of PBKDF2, counted once for every block of its hash, and the most
 *   passes of Argon2, from 1 to [HARD_MAXIMUM_ITERATIONS]; 5,000,000 by default. The crypto policy bounds the
 *   iterations of PBKDF2 as well.
 * @property maximumParallelism the most lanes `p` of scrypt and Argon2, from 1 to [HARD_MAXIMUM_PARALLELISM]; 16 by
 *   default. krypt computes the lanes one after the other.
 * @property saltBytes the sizes of a salt in bytes, within 1 to [HARD_MAXIMUM_SALT_BYTES]; 8 to 64 by default. The salt
 *   of bcrypt always has 16 bytes.
 * @property hashBytes the sizes of a hash in bytes, within [HARD_MINIMUM_HASH_BYTES] to [HARD_MAXIMUM_HASH_BYTES]; 16
 *   to 128 by default. The hash of bcrypt always has 23 bytes.
 * @throws com.davils.kore.core.validation.report.ValidationException if a bound lies outside its hard ceiling or a
 *   range is empty.
 * @since 2.1.0
 */
public class ForeignPasswordLimits(
    public val maximumEncodedLength: Int = DEFAULT_MAXIMUM_ENCODED_LENGTH,
    public val maximumPasswordLength: Int = DEFAULT_MAXIMUM_PASSWORD_LENGTH,
    public val maximumMemoryKib: Int = DEFAULT_MAXIMUM_MEMORY_KIB,
    public val maximumWorkKib: Int = DEFAULT_MAXIMUM_WORK_KIB,
    public val maximumBcryptCost: Int = DEFAULT_MAXIMUM_BCRYPT_COST,
    public val maximumIterations: Int = DEFAULT_MAXIMUM_ITERATIONS,
    public val maximumParallelism: Int = DEFAULT_MAXIMUM_PARALLELISM,
    public val saltBytes: IntRange = DEFAULT_MINIMUM_SALT..DEFAULT_MAXIMUM_SALT,
    public val hashBytes: IntRange = HARD_MINIMUM_HASH_BYTES..DEFAULT_MAXIMUM_HASH,
) : Validatable {
    init {
        validateOrThrow(SUBJECT)
    }

    private val values: List<Any>
        get() = listOf(
            maximumEncodedLength,
            maximumPasswordLength,
            maximumMemoryKib,
            maximumWorkKib,
            maximumBcryptCost,
            maximumIterations,
            maximumParallelism,
            saltBytes,
            hashBytes,
        )

    /**
     * Checks every bound against its hard ceiling.
     *
     * @receiver the validation that collects the violations.
     * @since 2.1.0
     */
    override fun ValidationScope.validate() {
        inRange(
            property = ::maximumEncodedLength,
            value = maximumEncodedLength,
            range = 1..HARD_MAXIMUM_ENCODED_LENGTH,
        )
        inRange(
            property = ::maximumPasswordLength,
            value = maximumPasswordLength,
            range = 1..HARD_MAXIMUM_PASSWORD_LENGTH,
        )
        inRange(property = ::maximumMemoryKib, value = maximumMemoryKib, range = 1..HARD_MAXIMUM_MEMORY_KIB)
        inRange(property = ::maximumWorkKib, value = maximumWorkKib, range = 1..HARD_MAXIMUM_WORK_KIB)
        inRange(
            property = ::maximumBcryptCost,
            value = maximumBcryptCost,
            range = HARD_MINIMUM_BCRYPT_COST..HARD_MAXIMUM_BCRYPT_COST,
        )
        inRange(property = ::maximumIterations, value = maximumIterations, range = 1..HARD_MAXIMUM_ITERATIONS)
        inRange(property = ::maximumParallelism, value = maximumParallelism, range = 1..HARD_MAXIMUM_PARALLELISM)
        inRange(property = ::saltBytes, value = saltBytes.first, range = 1..HARD_MAXIMUM_SALT_BYTES)
        inRange(property = ::saltBytes, value = saltBytes.last, range = saltBytes.first..HARD_MAXIMUM_SALT_BYTES)
        inRange(
            property = ::hashBytes,
            value = hashBytes.first,
            range = HARD_MINIMUM_HASH_BYTES..HARD_MAXIMUM_HASH_BYTES,
        )
        inRange(property = ::hashBytes, value = hashBytes.last, range = hashBytes.first..HARD_MAXIMUM_HASH_BYTES)
    }

    /**
     * Compares every bound.
     *
     * @param other the other object.
     * @return true if [other] has the same bounds.
     * @since 2.1.0
     */
    override fun equals(other: Any?): Boolean = other is ForeignPasswordLimits && values == other.values

    /**
     * Hashes every bound.
     *
     * @return the hash.
     * @since 2.1.0
     */
    override fun hashCode(): Int = values.hashCode()

    /**
     * Shows every bound.
     *
     * @return the limits as text.
     * @since 2.1.0
     */
    override fun toString(): String = "ForeignPasswordLimits(maximumEncodedLength=$maximumEncodedLength, " +
        "maximumPasswordLength=$maximumPasswordLength, maximumMemoryKib=$maximumMemoryKib, " +
        "maximumWorkKib=$maximumWorkKib, maximumBcryptCost=$maximumBcryptCost, " +
        "maximumIterations=$maximumIterations, maximumParallelism=$maximumParallelism, " +
        "saltBytes=$saltBytes, hashBytes=$hashBytes)"

    /**
     * The hard ceilings and the default limits.
     *
     * @since 2.1.0
     */
    public companion object {
        /**
         * The hard ceiling of [maximumEncodedLength]: 4,096 characters.
         *
         * @since 2.1.0
         */
        public const val HARD_MAXIMUM_ENCODED_LENGTH: Int = 4_096

        /**
         * The hard ceiling of [maximumPasswordLength]: 1,048,576 UTF-16 code units.
         *
         * @since 2.1.0
         */
        public const val HARD_MAXIMUM_PASSWORD_LENGTH: Int = 1_024 * 1_024

        /**
         * The hard ceiling of [maximumMemoryKib]: 2 GiB.
         *
         * @since 2.1.0
         */
        public const val HARD_MAXIMUM_MEMORY_KIB: Int = 2 * 1_024 * 1_024

        /**
         * The hard ceiling of [maximumWorkKib]: 64 GiB.
         *
         * @since 2.1.0
         */
        public const val HARD_MAXIMUM_WORK_KIB: Int = 64 * 1_024 * 1_024

        /**
         * The lowest cost bcrypt defines, and the floor of [maximumBcryptCost]: 4.
         *
         * @since 2.1.0
         */
        public const val HARD_MINIMUM_BCRYPT_COST: Int = 4

        /**
         * The highest cost bcrypt defines, and the hard ceiling of [maximumBcryptCost]: 31, which takes days.
         *
         * @since 2.1.0
         */
        public const val HARD_MAXIMUM_BCRYPT_COST: Int = 31

        /**
         * The hard ceiling of [maximumIterations]: 10,000,000.
         *
         * @since 2.1.0
         */
        public const val HARD_MAXIMUM_ITERATIONS: Int = 10_000_000

        /**
         * The hard ceiling of [maximumParallelism]: 255.
         *
         * @since 2.1.0
         */
        public const val HARD_MAXIMUM_PARALLELISM: Int = 255

        /**
         * The hard ceiling of [saltBytes]: 1,024 bytes.
         *
         * @since 2.1.0
         */
        public const val HARD_MAXIMUM_SALT_BYTES: Int = 1_024

        /**
         * The floor of [hashBytes]: 16 bytes, below which another password could match by chance.
         *
         * @since 2.1.0
         */
        public const val HARD_MINIMUM_HASH_BYTES: Int = 16

        /**
         * The hard ceiling of [hashBytes]: 1,024 bytes.
         *
         * @since 2.1.0
         */
        public const val HARD_MAXIMUM_HASH_BYTES: Int = 1_024

        /**
         * The default limits.
         *
         * @since 2.1.0
         */
        public val Default: ForeignPasswordLimits = ForeignPasswordLimits()
    }
}
