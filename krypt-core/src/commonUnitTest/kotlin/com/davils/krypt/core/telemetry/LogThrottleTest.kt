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

@file:OptIn(DavilsInternal::class)

package com.davils.krypt.core.telemetry

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.kore.kheck.LogLevel
import com.davils.kore.kheck.record.LogValue
import com.davils.kore.testing.TestClock
import com.davils.krypt.testing.LoggedRecord
import com.davils.krypt.testing.RecordingLogger
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.shouldBe
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

private const val COMPONENT: String = "probe"
private const val REFUSED: String = "refused"
private const val OTHER: String = "other"
private const val MESSAGE: String = "A peer was refused"
private const val SUPPRESSED: String = "krypt.suppressed"
private const val BURST: Int = 1_000

private fun suppressedOf(record: LoggedRecord): LogValue? = record.fields[SUPPRESSED]

private fun throttleOf(logger: RecordingLogger, clock: TestClock): LogThrottle =
    LogThrottle(writer = LogWriter(logger, COMPONENT), clock = clock)

class LogThrottleTest : FunSpec({
    test("writes one record per category and window and counts the rest into the next record") {
        val logger = RecordingLogger()
        val clock = TestClock()
        val throttle = throttleOf(logger, clock)
        repeat(BURST) { throttle.write(category = REFUSED, level = LogLevel.Warn) { MESSAGE } }
        logger.records.size shouldBe 1
        suppressedOf(logger.records.single()).shouldBeNull()
        clock.advanceBy(LogThrottle.DEFAULT_WINDOW)
        throttle.write(category = REFUSED, level = LogLevel.Warn) { MESSAGE }
        logger.records.size shouldBe 2
        suppressedOf(logger.records.last()) shouldBe LogValue.Integer(BURST - 1L)
        clock.advanceBy(LogThrottle.DEFAULT_WINDOW)
        throttle.write(category = REFUSED, level = LogLevel.Warn) { MESSAGE }
        suppressedOf(logger.records.last()).shouldBeNull()
    }

    test("keeps the categories apart") {
        val logger = RecordingLogger()
        val throttle = throttleOf(logger, TestClock())
        throttle.write(category = REFUSED, level = LogLevel.Warn) { REFUSED }
        throttle.write(category = OTHER, level = LogLevel.Warn) { OTHER }
        throttle.write(category = REFUSED, level = LogLevel.Warn) { REFUSED }
        logger.records.map { record -> record.message } shouldContainExactly listOf(REFUSED, OTHER)
    }

    test("shares one window among the categories past its maximum") {
        val logger = RecordingLogger()
        val throttle = throttleOf(logger, TestClock())
        repeat(LogThrottle.MAXIMUM_CATEGORIES + BURST) { index ->
            throttle.write(category = "category-$index", level = LogLevel.Warn) { MESSAGE }
        }
        logger.records.size shouldBe LogThrottle.MAXIMUM_CATEGORIES + 1
    }

    test("counts nothing while the level is disabled") {
        val logger = RecordingLogger(threshold = LogLevel.Error)
        val clock = TestClock()
        val throttle = throttleOf(logger, clock)
        repeat(BURST) { throttle.write(category = REFUSED, level = LogLevel.Warn) { MESSAGE } }
        throttle.write(category = REFUSED, level = LogLevel.Error) { MESSAGE }
        suppressedOf(logger.records.single()).shouldBeNull()
    }

    test("writes once more within a shorter window of its own and refuses a window that is not positive") {
        val logger = RecordingLogger()
        val clock = TestClock()
        val throttle = LogThrottle(writer = LogWriter(logger, COMPONENT), clock = clock, window = 1.seconds)
        throttle.write(category = REFUSED, level = LogLevel.Warn) { MESSAGE }
        clock.advanceBy(1.seconds)
        throttle.write(category = REFUSED, level = LogLevel.Warn) { MESSAGE }
        logger.records.size shouldBe 2
        shouldThrow<IllegalArgumentException> {
            LogThrottle(writer = LogWriter(logger, COMPONENT), clock = clock, window = Duration.ZERO)
        }
    }
})
