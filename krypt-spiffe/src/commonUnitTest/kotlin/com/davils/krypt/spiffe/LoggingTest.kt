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

package com.davils.krypt.spiffe

import com.davils.kore.kheck.LogLevel
import com.davils.kore.kheck.record.LogValue
import com.davils.krypt.core.environment
import com.davils.krypt.primitive.Crypto
import com.davils.krypt.spiffe.bundle.BundleFailure
import com.davils.krypt.spiffe.bundle.BundleSet
import com.davils.krypt.spiffe.bundle.TrustBundle
import com.davils.krypt.spiffe.bundle.TrustBundles
import com.davils.krypt.spiffe.fixture.AUDIENCE
import com.davils.krypt.spiffe.fixture.FixedClock
import com.davils.krypt.spiffe.fixture.Minted
import com.davils.krypt.spiffe.fixture.domain
import com.davils.krypt.spiffe.fixture.failure
import com.davils.krypt.spiffe.fixture.failureOf
import com.davils.krypt.spiffe.fixture.foreign
import com.davils.krypt.spiffe.jwt.JwtSvidFailure
import com.davils.krypt.spiffe.jwt.JwtSvidValidator
import com.davils.krypt.spiffe.source.SourceFailure
import com.davils.krypt.spiffe.source.X509Source
import com.davils.krypt.spiffe.x509.X509SvidFailure
import com.davils.krypt.spiffe.x509.X509SvidValidator
import com.davils.krypt.testing.RecordingLogger
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe

private const val JWT_REFUSED: String = "A JWT-SVID was refused"
private const val ACCEPTED: String = "A SPIFFE bundle was accepted"
private const val OTHER_AUDIENCE: String = "billing"
private const val FAILURE_KEY: String = "spiffe.failure"
private const val TRUST_DOMAIN_KEY: String = "spiffe.trust_domain"
private const val ATTEMPTS: Int = 20
private const val HIGH: Long = 5L
private const val LOW: Long = 1L

private fun loggedCrypto(logger: RecordingLogger): Crypto = Crypto(
    environment {
        this.logger = logger
        clock = FixedClock
    },
)

private fun setOf(vararg bundles: TrustBundle): BundleSet = BundleSet(bundles.toList())

class LoggingTest : FunSpec({
    test("a refused JWT-SVID is a warning with its failure, written once a minute, never with the token") {
        val logger = RecordingLogger()
        val minted = Minted.of()
        val validator = JwtSvidValidator(loggedCrypto(logger), minted.bundles)
        val token = minted.token()
        repeat(ATTEMPTS) {
            validator.failureOf(token = token, audience = OTHER_AUDIENCE) shouldBe JwtSvidFailure.WrongAudience
        }
        validator.failureOf(token = "$token.") shouldBe JwtSvidFailure.Malformed
        val records = logger.of(JWT_REFUSED)
        records.map { record -> record.text(FAILURE_KEY) } shouldContainExactly
            listOf(JwtSvidFailure.WrongAudience.name, JwtSvidFailure.Malformed.name)
        records.forEach { record -> record.level shouldBe LogLevel.Warn }
        token.split('.').forEach { part -> logger.reveals(part).shouldBeFalse() }
        validator.failureOf(token = token, audience = AUDIENCE) shouldBe null
        logger.of(JWT_REFUSED).size shouldBe 2
    }

    test("a source writes each new bundle and every refused update") {
        val logger = RecordingLogger()
        val source = X509Source(environment = loggedCrypto(logger).environment)
        source.updateBundles(setOf(TrustBundle(domain, sequence = HIGH))).failure() shouldBe null
        source.updateBundles(setOf(TrustBundle(domain, sequence = HIGH))).failure() shouldBe null
        source.updateBundles(setOf(TrustBundle(domain, sequence = LOW))).failure() shouldBe SourceFailure.Rollback
        val accepted = logger.of(ACCEPTED).single()
        accepted.text(TRUST_DOMAIN_KEY) shouldBe domain.name
        accepted.fields["spiffe.sequence"] shouldBe LogValue.Integer(HIGH)
        val refused = logger.of("An update of the SVIDs and bundles was refused").single()
        refused.level shouldBe LogLevel.Warn
        refused.text(FAILURE_KEY) shouldBe SourceFailure.Rollback.name
        val both = setOf(TrustBundle(domain, sequence = HIGH), TrustBundle(foreign))
        source.updateBundles(both).failure() shouldBe null
        val domains = logger.of(ACCEPTED).map { record -> record.text(TRUST_DOMAIN_KEY) }
        domains shouldContainExactly listOf(domain.name, foreign.name)
    }

    test("a refused X.509-SVID and a refused bundle are warnings with their failure") {
        val logger = RecordingLogger()
        val logged = loggedCrypto(logger)
        X509SvidValidator(logged, X509Source()).failureOf(emptyList()) shouldBe X509SvidFailure.EmptyChain
        val svid = logger.of("An X.509-SVID was refused").single()
        svid.text(FAILURE_KEY) shouldBe X509SvidFailure.EmptyChain.name
        TrustBundles(logged).failureOf("{") shouldBe BundleFailure.Malformed
        val bundle = logger.of("A SPIFFE bundle was refused").single()
        bundle.text(TRUST_DOMAIN_KEY) shouldBe domain.name
        val map = TrustBundles(logged).decodeMap("[")
        map.failure() shouldBe BundleFailure.Malformed
    }
})
