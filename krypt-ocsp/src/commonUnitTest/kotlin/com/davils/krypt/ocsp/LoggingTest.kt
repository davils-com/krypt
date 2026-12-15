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

package com.davils.krypt.ocsp

import com.davils.kore.kheck.LogLevel
import com.davils.krypt.core.environment
import com.davils.krypt.ocsp.fixture.FixedClock
import com.davils.krypt.ocsp.fixture.NOW
import com.davils.krypt.ocsp.fixture.Scenario
import com.davils.krypt.primitive.Crypto
import com.davils.krypt.testing.RecordingLogger
import com.davils.krypt.x509.path.TrustAnchor
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.shouldBe
import kotlinx.io.bytestring.ByteString

private const val CAUSE: String = "responder at ocsp.internal refused the credentials"

class LoggingTest : FunSpec({
    test("a failing source is written with the type of the failure, never its message") {
        val logger = RecordingLogger()
        val logged = Ocsp(
            Crypto(
                environment {
                    clock = FixedClock
                    this.logger = logger
                },
            ),
        )
        val scenario = Scenario.create()
        val checker = OcspRevocationChecker(logged, { _, _, _ -> error(CAUSE) })
        val anchor = TrustAnchor.of(scenario.authority.certificate)
        checker.check(certificate = scenario.leaf, issuer = null, anchor = anchor, at = NOW)
        val record = logger.of("The OCSP response source failed").single()
        record.level shouldBe LogLevel.Warn
        record.logger shouldBe "krypt.ocsp"
        record.text("error.type") shouldBe "IllegalStateException"
        logger.reveals(CAUSE).shouldBeFalse()
    }

    test("a response that cannot be read is written once") {
        val logger = RecordingLogger()
        val logged = Ocsp(Crypto(environment { this.logger = logger }))
        val scenario = Scenario.create()
        val checker = OcspRevocationChecker(logged, { _, _, _ -> ByteString(1, 2, 3) })
        val anchor = TrustAnchor.of(scenario.authority.certificate)
        checker.check(certificate = scenario.leaf, issuer = null, anchor = anchor, at = NOW)
        logger.of("The OCSP response source returned no usable response").size shouldBe 1
    }
})
