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
import com.davils.kore.kheck.record.LogEvent
import com.davils.kore.kheck.record.LogValue

private const val SECRET: String = "<secret>"
private const val NULL: String = "null"

/**
 * One record a [RecordingLogger] kept.
 *
 * @property level the level of the record.
 * @property logger the full name of the logger that wrote it, such as `krypt.primitive`.
 * @property event the event.
 * @since 2.0.0
 */
public class LoggedRecord internal constructor(
    public val level: LogLevel,
    public val logger: String,
    public val event: LogEvent,
) {
    /**
     * The message of the event.
     *
     * @since 2.0.0
     */
    public val message: String get() = event.message

    /**
     * The fields of the event.
     *
     * @since 2.0.0
     */
    public val fields: Map<String, LogValue> get() = event.fields

    /**
     * Everything the record holds as one unbounded text: the logger, the message, every field and the type and message
     * of the cause.
     *
     * @since 2.0.0
     */
    public val text: String
        get() {
            val values = fields.entries.joinToString(separator = " ") { (key, value) -> "$key=${rendered(value)}" }
            val cause = event.cause
            val causeText = cause?.let { found -> described(found) }.orEmpty()
            return "$level $logger $message $values $causeText"
        }

    /**
     * Returns the text of the field [key].
     *
     * @param key the key of the field.
     * @return its text, or null if the field is missing or not text.
     * @since 2.0.0
     */
    public fun text(key: String): String? = when (val value = fields[key]) {
        is LogValue.Text -> value.value

        is LogValue.Integer, is LogValue.Decimal, is LogValue.Bool, is LogValue.Timestamp, is LogValue.Elapsed,
        LogValue.Secret, is LogValue.Items, is LogValue.Entries, LogValue.Null, null,
        -> null
    }

    /**
     * Shows the record.
     *
     * @return the level, the logger and the message.
     * @since 2.0.0
     */
    override fun toString(): String = "LoggedRecord($level, $logger, $event)"
}

private fun rendered(value: LogValue): String = when (value) {
    is LogValue.Text -> value.value
    is LogValue.Integer -> value.value.toString()
    is LogValue.Decimal -> value.value.toString()
    is LogValue.Bool -> value.isTrue.toString()
    is LogValue.Timestamp -> value.instant.toString()
    is LogValue.Elapsed -> value.duration.toString()
    LogValue.Secret -> SECRET
    is LogValue.Items -> value.values.joinToString(separator = " ") { item -> rendered(item) }
    is LogValue.Entries -> entries(value)
    LogValue.Null -> NULL
}

private fun entries(value: LogValue.Entries): String =
    value.values.entries.joinToString(separator = " ") { (key, item) -> "$key=${rendered(item)}" }

private fun described(cause: Throwable): String {
    val type = cause::class.simpleName.orEmpty()
    return "$type ${cause.message.orEmpty()}"
}
