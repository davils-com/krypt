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

package com.davils.krypt.tls

import com.davils.kore.kheck.LogLevel
import com.davils.krypt.authority.profile.CertificateProfile
import com.davils.krypt.core.environment
import com.davils.krypt.primitive.Crypto
import com.davils.krypt.testing.RecordingLogger
import com.davils.krypt.tls.fixture.FOREIGN_ID
import com.davils.krypt.tls.fixture.Pki
import com.davils.krypt.tls.fixture.SERVER_NAME
import com.davils.krypt.tls.fixture.SPIFFE_ID
import com.davils.krypt.tls.fixture.connect
import com.davils.krypt.tls.fixture.serverConfiguration
import com.davils.krypt.tls.peer.peerPolicy
import com.davils.krypt.tls.trust.TrustFailure
import com.davils.krypt.x509.extension.KeyPurposes
import com.davils.krypt.x509.name.GeneralName
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe

private const val PLACED: String = "A TLS identity was put in place"
private const val REPLACED: String = "The TLS trust anchors were replaced"
private const val REFUSED: String = "A TLS peer was refused"
private const val PEM_BOUNDARY: String = "-----"
private const val ATTEMPTS: Int = 5

private fun loggedCrypto(logger: RecordingLogger): Crypto = Crypto(environment { this.logger = logger })

private suspend fun serverOf(pki: Pki, id: String): TlsContext {
    val identity = pki.custom(listOf(SERVER_NAME, GeneralName.Uri(id))) {
        extendedKeyUsage(listOf(KeyPurposes.ServerAuth))
    }
    return TlsContext(serverConfiguration(pki, listOf(identity)))
}

class LoggingTest : FunSpec({
    test("a rotation writes each new identity and the number of anchors, never the key") {
        val logger = RecordingLogger()
        val logged = loggedCrypto(logger)
        val pki = Pki.create()
        val identity = pki.identity(CertificateProfile.TlsClient, GeneralName.Uri(SPIFFE_ID))
        val context = TlsContext(tls(TlsRole.Client, logged) { trust { anchors = listOf(pki.anchor) } })
        context.rotate(identities = listOf(identity), anchors = listOf(pki.anchor, Pki.create("Other").anchor))
        val placed = logger.of(PLACED).single()
        placed.level shouldBe LogLevel.Info
        placed.logger shouldBe "krypt.tls"
        placed.text("spiffe.id") shouldBe SPIFFE_ID
        placed.text("x509.subject") shouldBe identity.certificate.subject.rfc4514()
        placed.text("x509.not_after") shouldBe identity.certificate.notAfter.toString()
        val replaced = logger.of(REPLACED).single()
        replaced.fields.keys shouldContainExactly setOf("krypt.anchors")
        val pem = logged.keys.encodePem(identity.privateKey)
        val body = pem.lines().filterNot { line -> line.isBlank() || line.startsWith(PEM_BOUNDARY) }
        body.forEach { line -> logger.reveals(line).shouldBeFalse() }
    }

    test("a refused peer is a warning with its failure, written once however often it is refused") {
        val logger = RecordingLogger()
        val pki = Pki.create()
        val other = Pki.create("Other")
        val configuration = tls(TlsRole.Client, loggedCrypto(logger)) { trust { anchors = listOf(other.anchor) } }
        val client = TlsContext(configuration)
        val server = serverOf(pki, SPIFFE_ID)
        repeat(ATTEMPTS) { connect(client = client, server = server).isEstablished shouldBe false }
        val refused = logger.of(REFUSED).single()
        refused.level shouldBe LogLevel.Warn
        refused.text("tls.failure") shouldBe TrustFailure.NoTrustedPath.name
        refused.text("tls.peer.role") shouldBe TlsRole.Server.name
    }

    test("a peer the authorizer refuses is written with its SPIFFE id and its subject") {
        val logger = RecordingLogger()
        val pki = Pki.create()
        val configuration = tls(TlsRole.Client, loggedCrypto(logger)) {
            trust { anchors = listOf(pki.anchor) }
            authorizer = peerPolicy { uri(SPIFFE_ID) }
        }
        val client = TlsContext(configuration)
        connect(client = client, server = serverOf(pki, FOREIGN_ID)).isEstablished shouldBe false
        val refused = logger.of(REFUSED).single()
        refused.text("tls.failure") shouldBe TrustFailure.Unauthorized.name
        refused.text("spiffe.id") shouldBe FOREIGN_ID
        connect(client = client, server = serverOf(pki, SPIFFE_ID)).isEstablished shouldBe true
        logger.of(REFUSED).size shouldBe 1
    }
})
