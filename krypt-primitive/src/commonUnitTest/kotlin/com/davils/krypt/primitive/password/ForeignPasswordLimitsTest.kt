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

import com.davils.kore.core.validation.report.ValidationException
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain

class ForeignPasswordLimitsTest : FunSpec({
    test("every limit accepts its floor and its hard ceiling and refuses one past either") {
        val builders: List<Pair<IntRange, (Int) -> ForeignPasswordLimits>> = listOf(
            1..ForeignPasswordLimits.HARD_MAXIMUM_ENCODED_LENGTH to
                { value -> ForeignPasswordLimits(maximumEncodedLength = value) },
            1..ForeignPasswordLimits.HARD_MAXIMUM_PASSWORD_LENGTH to
                { value -> ForeignPasswordLimits(maximumPasswordLength = value) },
            1..ForeignPasswordLimits.HARD_MAXIMUM_MEMORY_KIB to
                { value -> ForeignPasswordLimits(maximumMemoryKib = value) },
            1..ForeignPasswordLimits.HARD_MAXIMUM_WORK_KIB to
                { value -> ForeignPasswordLimits(maximumWorkKib = value) },
            ForeignPasswordLimits.HARD_MINIMUM_BCRYPT_COST..ForeignPasswordLimits.HARD_MAXIMUM_BCRYPT_COST to
                { value -> ForeignPasswordLimits(maximumBcryptCost = value) },
            1..ForeignPasswordLimits.HARD_MAXIMUM_ITERATIONS to
                { value -> ForeignPasswordLimits(maximumIterations = value) },
            1..ForeignPasswordLimits.HARD_MAXIMUM_PARALLELISM to
                { value -> ForeignPasswordLimits(maximumParallelism = value) },
            1..ForeignPasswordLimits.HARD_MAXIMUM_SALT_BYTES to
                { value -> ForeignPasswordLimits(saltBytes = value..value) },
            ForeignPasswordLimits.HARD_MINIMUM_HASH_BYTES..ForeignPasswordLimits.HARD_MAXIMUM_HASH_BYTES to
                { value -> ForeignPasswordLimits(hashBytes = value..value) },
        )
        builders.forEach { (range, build) ->
            build(range.first) shouldNotBe ForeignPasswordLimits.Default
            build(range.last) shouldNotBe ForeignPasswordLimits.Default
            shouldThrow<ValidationException> { build(range.first - 1) }
            shouldThrow<ValidationException> { build(range.last + 1) }
        }
    }

    test("an empty range is refused") {
        shouldThrow<ValidationException> { ForeignPasswordLimits(saltBytes = IntRange(start = 16, endInclusive = 8)) }
        shouldThrow<ValidationException> { ForeignPasswordLimits(hashBytes = IntRange.EMPTY) }
    }

    test("limits compare by every value") {
        ForeignPasswordLimits() shouldBe ForeignPasswordLimits.Default
        ForeignPasswordLimits().hashCode() shouldBe ForeignPasswordLimits.Default.hashCode()
        ForeignPasswordLimits.Default.equals("limits") shouldBe false
        ForeignPasswordLimits.Default.toString() shouldContain "saltBytes=8..64, hashBytes=16..128"
    }
})
