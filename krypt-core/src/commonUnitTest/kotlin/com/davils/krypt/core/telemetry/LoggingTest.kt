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
import com.davils.kore.kheck.Logger
import com.davils.krypt.core.Environment
import com.davils.krypt.core.audit.AuditAction
import com.davils.krypt.core.audit.AuditOutcome
import com.davils.krypt.core.environment
import com.davils.krypt.core.fixture.BrokenLogger
import com.davils.krypt.core.fixture.ProbeEvent
import com.davils.krypt.testing.RecordingLogger
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.booleans.shouldBeTrue
import io.kotest.matchers.shouldBe

private const val SUBJECT: String = "tenant-4711"
private const val CAUSE: String = "the audit store at db-7 is down"
private const val ATTRIBUTE: String = "attribute-value-of-the-entry"
private const val AUDIT_FAILED: String = "The audit sink could not record an entry"
private const val EVENT_SENT: String = "A component of krypt sent an event"
private const val COMPONENT: String = "probe"
private const val WRITTEN: String = "written"
private const val CATEGORY: String = "krypt.$COMPONENT"
private val ACTION: AuditAction = AuditAction("probe.done")

class LoggingTest : FunSpec({
    context("the environment") {
        test("writes nowhere by default and passes its logger on") {
            Environment.Default.logger shouldBe Logger.None
            val logger = RecordingLogger()
            val derived = environment(environment { this.logger = logger }) { eventCapacity = 2 }
            derived.logger shouldBe logger
        }

        test("hands a child of its logger to kontinuity") {
            val logger = RecordingLogger()
            val resilience = environment { this.logger = logger }.resilience()
            resilience.logging.logger.name.value shouldBe "krypt.resilience"
        }

        test("hands no logger to kontinuity when its logger fails") {
            val resilience = environment { logger = BrokenLogger(isChildBroken = true) }.resilience()
            resilience.logging.logger shouldBe Logger.None
        }
    }

    context("a log writer") {
        test("writes to the child of its category") {
            val logger = RecordingLogger()
            LogWriter(logger, COMPONENT).write(LogLevel.Info) { WRITTEN }
            logger.records.single().logger shouldBe CATEGORY
        }

        test("contains and counts a failing logger") {
            val writer = LogWriter(BrokenLogger(), COMPONENT)
            writer.write(LogLevel.Info) { WRITTEN }
            writer.isEnabled(LogLevel.Info).shouldBeTrue()
            writer.failures shouldBe 1L
        }

        test("falls back to no logger when the child cannot be made") {
            val writer = LogWriter(BrokenLogger(isChildBroken = true), COMPONENT)
            writer.write(LogLevel.Info) { WRITTEN }
            writer.isEnabled(LogLevel.Error).shouldBeFalse()
            writer.failures shouldBe 1L
        }

        test("builds no record below the threshold") {
            val logger = RecordingLogger(threshold = LogLevel.Warn)
            val built = mutableListOf<LogLevel>()
            LogWriter(logger, COMPONENT).write(LogLevel.Debug) {
                built += LogLevel.Debug
                WRITTEN
            }
            built shouldBe emptyList()
            logger.records shouldBe emptyList()
        }
    }

    context("an event sink") {
        test("writes every event with its component, even without a listener") {
            val logger = RecordingLogger()
            val sink = EventSink(environment { this.logger = logger }, ProbeEvent.TOPIC) { event ->
                field(name = "probe.sequence", value = event.sequence)
            }
            sink.emit { ProbeEvent(sequence = 3) }
            val record = logger.of(EVENT_SENT).single()
            record.level shouldBe LogLevel.Info
            record.logger shouldBe "krypt.events"
            record.text(COMPONENT_KEY) shouldBe COMPONENT
            record.text(EVENT_KEY) shouldBe "ProbeEvent"
        }

        test("builds no event when nobody listens and nothing logs") {
            val sink = EventSink(Environment.Default, ProbeEvent.TOPIC)
            val built = mutableListOf<Int>()
            sink.emit {
                built += 1
                ProbeEvent(sequence = 1)
            }
            built shouldBe emptyList()
        }
    }

    context("an audit trail") {
        test("writes a failed entry with its action and the type of the failure only") {
            val logger = RecordingLogger()
            val trail = AuditTrail(
                environment {
                    this.logger = logger
                    audit({ _ -> error(CAUSE) })
                },
            )
            trail.record(
                action = ACTION,
                subject = SUBJECT,
                outcome = AuditOutcome.Succeeded,
                attributes = mapOf("key" to ATTRIBUTE),
            )
            val record = logger.of(AUDIT_FAILED).single()
            record.level shouldBe LogLevel.Warn
            record.text(ACTION_KEY) shouldBe ACTION.value
            record.text("error.type") shouldBe "IllegalStateException"
            logger.reveals(SUBJECT).shouldBeFalse()
            logger.reveals(CAUSE).shouldBeFalse()
            logger.reveals(ATTRIBUTE).shouldBeFalse()
        }

        test("writes an anonymous failure without a generated name") {
            val logger = RecordingLogger()
            val trail = AuditTrail(
                environment {
                    this.logger = logger
                    audit({ _ -> throw object : IllegalStateException(CAUSE) {} })
                },
            )
            trail.record(action = ACTION, subject = SUBJECT, outcome = AuditOutcome.Succeeded)
            val record = logger.of(AUDIT_FAILED).single()
            record.text("error.type") shouldBe "<anonymous>"
        }

        test("writes a failed entry of a required audit as an error") {
            val logger = RecordingLogger()
            val trail = AuditTrail(
                environment {
                    this.logger = logger
                    audit(sink = { _ -> error(CAUSE) }, required = true)
                },
            )
            trail.record(action = ACTION, subject = SUBJECT, outcome = AuditOutcome.Succeeded)
            logger.of(AUDIT_FAILED).single().level shouldBe LogLevel.Error
        }
    }
})
