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

@file:OptIn(ExperimentalAtomicApi::class)

package com.davils.krypt.core.telemetry

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.kore.kheck.LogLevel
import com.davils.kore.kheck.record.LogEventBuilder
import kotlin.concurrent.atomics.AtomicReference
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.fetchAndUpdate
import kotlin.time.Clock
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Instant

private const val SUPPRESSED_KEY: String = "krypt.suppressed"
private const val OVERFLOW: String = "<overflow>"

/**
 * Thins out the records of one [LogWriter] that an attacker can provoke at will, such as refused handshakes or
 * refused tokens, so they cannot flood the log. Internal to the krypt modules: it may change in any release.
 *
 * Per category, at most one record is written per [window]. The records in between are only counted, and the next
 * record written for the category carries their number in the field `krypt.suppressed`. Time is read from [clock];
 * the throttle starts no thread and no timer. At most [MAXIMUM_CATEGORIES] categories are told apart; every further
 * category shares one window, so the memory stays bounded whatever the categories are. A throttle is safe for
 * concurrent use.
 *
 * @param writer the writer the admitted records go to.
 * @param clock the clock of the environment.
 * @param window how long a category stays silent after a record; one minute by default.
 * @throws IllegalArgumentException if [window] is not positive.
 * @since 2.0.0
 */
@DavilsInternal
public class LogThrottle(
    private val writer: LogWriter,
    private val clock: Clock,
    private val window: Duration = DEFAULT_WINDOW,
) {
    private val windows = AtomicReference<Map<String, ThrottleWindow>>(emptyMap())

    init {
        require(window.isPositive()) { "The window of a log throttle is positive" }
    }

    /**
     * Writes one record of [category] unless a record of the category was written within the window, and counts it
     * otherwise. Nothing is counted while [level] is disabled.
     *
     * @param category the kind of record, such as the name of a failure; never text of an attacker.
     * @param level the level of the record.
     * @param event builds the fields and returns the message; it runs only if the record is written.
     * @since 2.0.0
     */
    public fun write(category: String, level: LogLevel, event: LogEventBuilder.() -> String) {
        if (!writer.isEnabled(level)) return
        val now = clock.now()
        val previous = windows.fetchAndUpdate { current -> advanced(current = current, category = category, now = now) }
        val key = keyOf(current = previous, category = category)
        val suppressed = admitted(found = previous[key], now = now) ?: return
        writer.write(level) {
            if (suppressed > 0L) field(name = SUPPRESSED_KEY, value = suppressed)
            event()
        }
    }

    private fun advanced(
        current: Map<String, ThrottleWindow>,
        category: String,
        now: Instant,
    ): Map<String, ThrottleWindow> {
        val key = keyOf(current = current, category = category)
        val found = current[key]
        val next = found?.takeUnless { open -> isOver(window = open, now = now) }?.let { open ->
            ThrottleWindow(start = open.start, suppressed = open.suppressed + 1L)
        } ?: ThrottleWindow(start = now, suppressed = 0L)
        return current + (key to next)
    }

    private fun admitted(found: ThrottleWindow?, now: Instant): Long? {
        val open = found ?: return 0L
        return open.suppressed.takeIf { isOver(window = open, now = now) }
    }

    private fun isOver(window: ThrottleWindow, now: Instant): Boolean = now >= window.start + this.window

    private fun keyOf(current: Map<String, ThrottleWindow>, category: String): String {
        val isKnown = category in current || current.size < MAXIMUM_CATEGORIES
        return category.takeIf { isKnown } ?: OVERFLOW
    }

    /**
     * The limits of a log throttle.
     *
     * @since 2.0.0
     */
    public companion object {
        /**
         * The window of a throttle unless it names one: one minute.
         *
         * @since 2.0.0
         */
        public val DEFAULT_WINDOW: Duration = 1.minutes

        /**
         * How many categories a throttle tells apart: 64.
         *
         * @since 2.0.0
         */
        public const val MAXIMUM_CATEGORIES: Int = 64
    }
}
