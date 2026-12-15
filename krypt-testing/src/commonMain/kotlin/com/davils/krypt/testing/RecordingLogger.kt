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

package com.davils.krypt.testing

import com.davils.kore.kheck.LogLevel
import com.davils.kore.kheck.Logger
import com.davils.kore.kheck.LoggerName
import com.davils.kore.kheck.record.LogEvent
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update

private const val ROOT: String = "krypt"

/**
 * A [Logger] for tests that keeps every record in memory, shared with every child it creates.
 *
 * Give it to an environment with `environment { logger = recording }`; krypt then writes to its children, such as
 * `krypt.primitive`. The logger is safe to share between coroutines and threads.
 *
 * @constructor Starts an empty logger with the root name `krypt` that records [threshold] and above.
 * @property name the name of this logger: `krypt`, or the name of a child below it.
 * @param threshold the lowest level recorded; [LogLevel.Trace] by default.
 * @param journal the records, shared by this logger and every child it creates.
 * @since 2.0.0
 */
public class RecordingLogger private constructor(
    override val name: LoggerName,
    private val threshold: LogLevel,
    private val journal: MutableStateFlow<List<LoggedRecord>>,
) : Logger {
    /**
     * Every record of this logger and of its children so far, oldest first.
     *
     * @since 2.0.0
     */
    public val records: List<LoggedRecord> get() = journal.value

    public constructor(threshold: LogLevel = LogLevel.Trace) : this(
        name = LoggerName(ROOT),
        threshold = threshold,
        journal = MutableStateFlow(emptyList()),
    )

    /**
     * Tells whether [level] is at or above the threshold.
     *
     * @param level the level.
     * @return true if records of the level are kept.
     * @since 2.0.0
     */
    override fun isEnabled(level: LogLevel): Boolean = level.isAtLeast(threshold)

    /**
     * Keeps [event] with its level and the name of this logger.
     *
     * @param level the level.
     * @param event the event.
     * @since 2.0.0
     */
    override fun emit(level: LogLevel, event: LogEvent) {
        val record = LoggedRecord(level = level, logger = name.value, event = event)
        journal.update { recorded -> recorded + record }
    }

    /**
     * Returns a child that records into the same journal.
     *
     * @param name the name of the child.
     * @return the child.
     * @since 2.0.0
     */
    override fun child(name: String): Logger = RecordingLogger(
        name = this.name.child(name),
        threshold = threshold,
        journal = journal,
    )

    /**
     * Returns the records with [message].
     *
     * @param message the message.
     * @return the records, oldest first.
     * @since 2.0.0
     */
    public fun of(message: String): List<LoggedRecord> = records.filter { record -> record.message == message }

    /**
     * Tells whether [text] appears anywhere in a record: its logger, its message, a field or its cause. A test proves
     * with it that no secret reached the log.
     *
     * @param text the text, such as the hex of a key.
     * @return true if a record contains it.
     * @since 2.0.0
     */
    public fun reveals(text: String): Boolean = records.any { record -> text in record.text }

    /**
     * Shows the number of records.
     *
     * @return the logger as text.
     * @since 2.0.0
     */
    override fun toString(): String = "RecordingLogger(${records.size} records)"
}
