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

package com.davils.krypt.acme

import com.davils.kore.kheck.LogLevel
import com.davils.krypt.acme.fixture.FlakyTransport
import com.davils.krypt.acme.fixture.failure
import com.davils.krypt.core.environment
import com.davils.krypt.primitive.Crypto
import com.davils.krypt.testing.RecordingLogger
import com.davils.krypt.testing.acme.FakeAcmeServer
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.shouldBe

class LoggingTest : FunSpec({
    coroutineTestScope = true

    test("a transport that keeps failing is written once, with its retries, never with the failure message") {
        val logger = RecordingLogger()
        val logged = Crypto(environment { this.logger = logger })
        val server = FakeAcmeServer(crypto = logged)
        val transport = FlakyTransport(server, failures = Int.MAX_VALUE)
        val client = AcmeClient(transport = transport, directoryUrl = server.directoryUrl, crypto = logged)
        client.directory().failure() shouldBe AcmeError.Transport
        val record = logger.of("The ACME transport failed").single()
        record.level shouldBe LogLevel.Warn
        record.logger shouldBe "krypt.acme"
        record.text("http.request.method") shouldBe "GET"
        record.text("error.type") shouldBe "IllegalStateException"
        val retries = logger.of("The ACME transport is tried again")
        retries.size shouldBe AcmeClient.DEFAULT_TRANSPORT_RETRY.maxAttempts - 1
        logger.reveals("connection reset").shouldBeFalse()
    }
})
