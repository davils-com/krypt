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
import com.davils.kore.kheck.record.LogValue
import com.davils.krypt.acme.account.ExternalAccountBinding
import com.davils.krypt.acme.fixture.DIRECTORY_URL
import com.davils.krypt.acme.fixture.FlakyTransport
import com.davils.krypt.acme.fixture.ScriptedTransport
import com.davils.krypt.acme.fixture.accountKey
import com.davils.krypt.acme.fixture.failure
import com.davils.krypt.acme.fixture.problemResponse
import com.davils.krypt.acme.fixture.response
import com.davils.krypt.acme.fixture.signer
import com.davils.krypt.acme.fixture.value
import com.davils.krypt.acme.order.ChallengeType
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.encoding.Hex
import com.davils.krypt.core.environment
import com.davils.krypt.primitive.Crypto
import com.davils.krypt.primitive.key.SecretKey
import com.davils.krypt.testing.RecordingLogger
import com.davils.krypt.testing.acme.FakeAcmeServer
import com.davils.krypt.testing.testCrypto
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import kotlinx.io.bytestring.decodeToString
import kotlin.time.Duration

private const val DOMAIN: String = "www.example.org"
private const val ACCOUNT_URL: String = "https://ca.test/acct/1"
private const val ORDER_URL: String = "https://ca.test/order/1"
private const val AUTHZ_URL: String = "https://ca.test/authz/1"
private const val ORDER_MESSAGE: String = "The ACME order reached a status"
private const val CHALLENGE_MESSAGE: String = "An ACME challenge failed"
private const val RATE_MESSAGE: String = "The ACME server limits the rate"
private const val TOKEN: String = "secretTokenValueOfTheChallenge0123"
private const val MAC_BYTES: Int = 32
private const val RETRY_SECONDS: Long = 120L
private const val MAXIMUM_DETAIL: Int = 256
private const val LONG_DETAIL: Int = 4_096
private const val SIGNATURE: String = """"signature":""""
private const val INVALID_ORDER: String = """{"status":"invalid","identifiers":[{"type":"dns","value":"a.b"}],""" +
    """"authorizations":[],"finalize":"https://ca.test/finalize/1",""" +
    """"error":{"type":"urn:ietf:params:acme:error:unauthorized","status":403}}"""
private const val RATE_LIMITED: String =
    """{"type":"urn:ietf:params:acme:error:rateLimited","detail":"too many orders","status":429}"""

private fun loggedCrypto(logger: RecordingLogger): Crypto = testCrypto { this.logger = logger }

private fun failedAuthorization(detail: String): String =
    """{"identifier":{"type":"dns","value":"a.b"},"status":"invalid","challenges":[""" +
        """{"type":"dns-01","url":"https://ca.test/ch/1","status":"invalid",""" +
        """"token":"$TOKEN",""" +
        """"error":{"type":"urn:ietf:params:acme:error:dns","detail":"$detail","status":400}}]}"""

private suspend fun scriptedSession(logger: RecordingLogger, vararg answers: AcmeResponse): AcmeSession {
    val client = AcmeClient(
        transport = ScriptedTransport(answers.toList()),
        directoryUrl = DIRECTORY_URL,
        crypto = loggedCrypto(logger),
    )
    return client.session(key = accountKey(), accountUrl = ACCOUNT_URL)
}

class LoggingTest : FunSpec({
    coroutineTestScope = true

    test("a transport that keeps failing is written once, with its retries, never with the failure message") {
        val logger = RecordingLogger()
        val logged = Crypto(environment { this.logger = logger })
        val server = FakeAcmeServer(crypto = logged)
        val transport = FlakyTransport(server, failures = Int.MAX_VALUE)
        val client = AcmeClient(transport = transport, directoryUrl = server.directoryUrl, crypto = logged)
        client.directory().failure() shouldBe AcmeError.Transport
        val record = logger.of("The ACME transport failed after every attempt").single()
        record.level shouldBe LogLevel.Warn
        record.logger shouldBe "krypt.acme"
        record.text("http.request.method") shouldBe "GET"
        record.text("error.type") shouldBe "IllegalStateException"
        val retries = logger.of("The ACME transport is tried again")
        retries.size shouldBe AcmeClient.DEFAULT_TRANSPORT_RETRY.maxAttempts - 1
        logger.reveals("connection reset").shouldBeFalse()
    }

    test("an order is written from its creation to its certificate, never with a key, nonce, JWS or token") {
        val logger = RecordingLogger()
        val logged = loggedCrypto(logger)
        val macKey = SecretKey.of(SecretBytes.copyOf(ByteArray(MAC_BYTES) { index -> (index + 1).toByte() }))
        val server = FakeAcmeServer(crypto = logged, externalAccounts = mapOf("kid-1" to macKey))
        val client = AcmeClient(transport = server, directoryUrl = server.directoryUrl, crypto = logged)
        val key = accountKey()
        val binding = ExternalAccountBinding(keyId = "kid-1", key = macKey)
        val account = client.newAccount(key = key, binding = binding).value()
        val session = client.session(key = key, accountUrl = account.url)
        val order = session.newOrder(identifiers = listOf(AcmeIdentifier.dns(DOMAIN))).value()
        val authorization = session.authorization(order.authorizations.single()).value()
        val challenge = authorization.challenge(ChallengeType.Dns01).shouldNotBeNull()
        val keyAuthorization = session.keyAuthorization(challenge)
        session.respond(challenge).value()
        session.awaitAuthorization(authorization = authorization, interval = Duration.ZERO).value()
        val ready = session.awaitOrder(order = order, interval = Duration.ZERO).value()
        val finalized = session.finalize(order = ready, signer = signer()).value()
        val issued = session.awaitOrder(order = finalized, interval = Duration.ZERO).value()
        val chain = session.certificate(issued.certificate.orEmpty()).value()
        val created = logger.of("The ACME order was created").single()
        created.level shouldBe LogLevel.Info
        created.text("acme.status") shouldBe "pending"
        val statuses = logger.of(ORDER_MESSAGE).map { record -> record.text("acme.status") }
        statuses.distinct() shouldContainExactly listOf("ready", "valid")
        val certificate = logger.of("The ACME server issued a certificate").single()
        certificate.text("x509.serial") shouldBe chain.leaf.serialNumber.toString()
        certificate.text("x509.not_after") shouldBe chain.leaf.notAfter.toString()
        logger.of(CHALLENGE_MESSAGE).size shouldBe 0
        val signatures = server.requests().map { request ->
            val body = request.body.decodeToString()
            body.substringAfter(SIGNATURE, missingDelimiterValue = "").substringBefore('"')
        }
        signatures.filter { signature -> signature.isNotEmpty() }.forEach { signature ->
            logger.reveals(signature).shouldBeFalse()
        }
        logger.reveals(challenge.token.orEmpty()).shouldBeFalse()
        logger.reveals(keyAuthorization).shouldBeFalse()
        val macHex = Hex.encode(ByteArray(MAC_BYTES) { index -> (index + 1).toByte() })
        logger.reveals(macHex).shouldBeFalse()
        logger.reveals(account.url).shouldBeFalse()
        logger.records.forEach { record -> record.text shouldNotContain "Replay-Nonce" }
    }

    test("a failed challenge is a warning with its problem, the detail cut and never the token") {
        val logger = RecordingLogger()
        val detail = "x".repeat(LONG_DETAIL)
        val session = scriptedSession(logger, response(body = failedAuthorization(detail)))
        session.authorization(AUTHZ_URL).value().status shouldBe AcmeStatus.Invalid
        val record = logger.of(CHALLENGE_MESSAGE).single()
        record.level shouldBe LogLevel.Warn
        record.text("acme.challenge.type") shouldBe "dns-01"
        record.text("acme.identifier") shouldBe "a.b"
        record.text("acme.problem.type") shouldBe "urn:ietf:params:acme:error:dns"
        record.text("acme.problem.detail") shouldBe detail.take(MAXIMUM_DETAIL)
        logger.reveals(TOKEN).shouldBeFalse()
    }

    test("an invalid order is a warning with its problem") {
        val logger = RecordingLogger()
        val session = scriptedSession(logger, response(body = INVALID_ORDER))
        session.order(ORDER_URL).value().status shouldBe AcmeStatus.Invalid
        val record = logger.of(ORDER_MESSAGE).single()
        record.level shouldBe LogLevel.Warn
        record.text("acme.problem.type") shouldBe "urn:ietf:params:acme:error:unauthorized"
    }

    test("a rate limit is a warning with the wait the server asks for") {
        val logger = RecordingLogger()
        val limited = problemResponse(body = RATE_LIMITED, status = 429, headers = listOf("Retry-After" to "120"))
        val session = scriptedSession(logger, limited)
        val refused = session.order(ORDER_URL)
        refused.failure().shouldNotBeNull()
        val record = logger.of(RATE_MESSAGE).single()
        record.level shouldBe LogLevel.Warn
        record.fields["acme.retry_after.seconds"] shouldBe LogValue.Integer(RETRY_SECONDS)
        record.text("acme.problem.detail") shouldBe "too many orders"
    }
})
