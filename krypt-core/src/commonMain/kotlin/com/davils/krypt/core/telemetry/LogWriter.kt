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
import com.davils.kore.core.failure.isolated
import com.davils.kore.kheck.LogLevel
import com.davils.kore.kheck.Logger
import com.davils.kore.kheck.log
import com.davils.kore.kheck.record.LogEventBuilder
import kotlin.concurrent.atomics.AtomicLong
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.plusAssign

/**
 * Writes the log records of one component of krypt to a child of the logger of its environment. Internal to the krypt
 * modules: it may change in any release.
 *
 * A failure of the logger, even a cancellation, is contained and counted in [failures]; it never changes an operation.
 * A record is built only when its level is enabled. A writer is safe for concurrent use.
 *
 * @param root the logger of the environment.
 * @param category the name of the child logger, such as `primitive`.
 * @since 2.0.0
 */
@DavilsInternal
public class LogWriter(root: Logger, category: String) {
    private val failureCount: AtomicLong = AtomicLong(0L)

    @PublishedApi
    internal val logger: Logger = childOf(root, category)

    /**
     * How often the logger failed.
     *
     * @since 2.0.0
     */
    public val failures: Long get() = failureCount.load()

    /**
     * Asks the logger whether a level is enabled; a failing logger counts as disabled.
     *
     * @param level the level.
     * @return whether records of the level are wanted.
     * @since 2.0.0
     */
    public fun isEnabled(level: LogLevel): Boolean {
        val enabled = isolated { logger.isEnabled(level) }
        return enabled.getOrElse {
            countFailure()
            false
        }
    }

    /**
     * Writes one record, containing and counting a failure of the logger.
     *
     * @param level the level of the record.
     * @param event builds the fields and returns the message; it runs only if the level is enabled.
     * @since 2.0.0
     */
    public inline fun write(level: LogLevel, crossinline event: LogEventBuilder.() -> String) {
        isolated { logger.log(level, event) }.onFailure { countFailure() }
    }

    @PublishedApi
    internal fun countFailure() {
        failureCount += 1L
    }

    private fun childOf(root: Logger, category: String): Logger {
        val created = isolated { root.child(category) }
        return created.getOrElse {
            countFailure()
            Logger.None
        }
    }
}
