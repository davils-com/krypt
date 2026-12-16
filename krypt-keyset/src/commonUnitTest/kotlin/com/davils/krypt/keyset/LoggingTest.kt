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

package com.davils.krypt.keyset

import com.davils.kore.kheck.LogLevel
import com.davils.krypt.core.encoding.Hex
import com.davils.krypt.core.environment
import com.davils.krypt.primitive.Crypto
import com.davils.krypt.testing.RecordingLogger
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe

private const val EVENT_SENT: String = "A component of krypt sent an event"

class LoggingTest : FunSpec({
    test("a rotation is written with its action, key id and algorithm, never with key material") {
        val logger = RecordingLogger()
        val logged = Keysets(Crypto(environment { this.logger = logger }))
        val first = logged.generate(KeyPurpose.Aead())
        val rotated = logged.rotate(first)
        val records = logger.of(EVENT_SENT)
        records.map { record -> record.text("krypt.action") } shouldContainExactly
            listOf(KeysetAction.Generated.audit.value, KeysetAction.Rotated.audit.value)
        records.map { record -> record.text("krypt.key.id") } shouldContainExactly
            listOf(first.primaryId.hex, rotated.primaryId.hex)
        records.forEach { record ->
            record.level shouldBe LogLevel.Info
            record.text("krypt.algorithm") shouldBe "Aead(AES-256-GCM)"
            record.text("krypt.component") shouldBe "keyset"
        }
        rotated.keys.forEach { key ->
            val exported = checkNotNull(key.secret).export()
            val material = exported.use { secret -> secret.reveal { bytes -> Hex.encode(bytes) } }
            logger.reveals(material).shouldBeFalse()
        }
    }
})
