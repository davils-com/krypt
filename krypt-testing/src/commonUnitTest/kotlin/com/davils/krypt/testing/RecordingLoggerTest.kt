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
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import kotlin.time.Duration.Companion.seconds
import kotlin.time.Instant

private const val MESSAGE: String = "An event"
private const val OTHER: String = "Another event"
private const val SECRET: String = "hunter2"
private const val NUMBER: Long = 42L
private const val FRACTION: Double = 1.5
private const val EPOCH_SECONDS: Long = 1_800_000_000L

private val FIELDS: Map<String, LogValue> = mapOf(
    "text" to LogValue.Text("value"),
    "integer" to LogValue.Integer(NUMBER),
    "decimal" to LogValue.Decimal(FRACTION),
    "bool" to LogValue.Bool(true),
    "time" to LogValue.Timestamp(Instant.fromEpochSeconds(EPOCH_SECONDS)),
    "elapsed" to LogValue.Elapsed(2.seconds),
    "secret" to LogValue.Secret,
    "items" to LogValue.Items(listOf(LogValue.Text("a"), LogValue.Integer(1))),
    "entries" to LogValue.Entries(mapOf("k" to LogValue.Text("v"))),
    "none" to LogValue.Null,
)

class RecordingLoggerTest : FunSpec({
    test("a record renders every kind of field, hides secrets and names its cause") {
        val logger = RecordingLogger()
        logger.emit(LogLevel.Info, LogEvent(MESSAGE, FIELDS, IllegalStateException("boom")))
        val record = logger.records.single()
        record.level shouldBe LogLevel.Info
        record.logger shouldBe "krypt"
        record.message shouldBe MESSAGE
        record.fields shouldBe FIELDS
        val text = record.text
        listOf(
            "text=value",
            "integer=42",
            "decimal=1.5",
            "bool=true",
            "time=2027-01-15T08:00:00Z",
            "elapsed=2s",
            "secret=<secret>",
            "items=a 1",
            "entries=k=v",
            "none=null",
            "IllegalStateException boom",
        ).forEach { part -> text shouldContain part }
        record.toString() shouldContain "Info"
    }

    test("text reads only text fields") {
        val logger = RecordingLogger()
        logger.emit(LogLevel.Warn, LogEvent(MESSAGE, FIELDS))
        val record = logger.records.single()
        record.text("text") shouldBe "value"
        FIELDS.keys.filter { key -> key != "text" }.forEach { key -> record.text(key) shouldBe null }
        record.text("missing") shouldBe null
    }

    test("a child shares the records, the threshold filters and the search finds by message and content") {
        val logger = RecordingLogger(threshold = LogLevel.Warn)
        logger.isEnabled(LogLevel.Info) shouldBe false
        logger.isEnabled(LogLevel.Error) shouldBe true
        val child = logger.child("primitive")
        child.isEnabled(LogLevel.Info) shouldBe false
        child.emit(LogLevel.Warn, LogEvent(MESSAGE, mapOf("password" to LogValue.Text(SECRET))))
        logger.emit(LogLevel.Error, LogEvent(OTHER))
        logger.records.map { record -> record.logger } shouldBe listOf("krypt.primitive", "krypt")
        logger.of(MESSAGE).single().level shouldBe LogLevel.Warn
        logger.of("unknown") shouldBe emptyList()
        logger.reveals(SECRET) shouldBe true
        logger.reveals("absent") shouldBe false
        logger.toString() shouldBe "RecordingLogger(2 records)"
    }
})
