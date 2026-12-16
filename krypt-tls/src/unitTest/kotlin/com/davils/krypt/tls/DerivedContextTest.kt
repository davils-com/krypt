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

@file:OptIn(ExperimentalAtomicApi::class)

package com.davils.krypt.tls

import com.davils.krypt.authority.profile.CertificateProfile
import com.davils.krypt.tls.fixture.Connection
import com.davils.krypt.tls.fixture.FOREIGN_ID
import com.davils.krypt.tls.fixture.HOST
import com.davils.krypt.tls.fixture.MESSAGE
import com.davils.krypt.tls.fixture.PORT
import com.davils.krypt.tls.fixture.Pki
import com.davils.krypt.tls.fixture.SERVER_NAME
import com.davils.krypt.tls.fixture.SPIFFE_ID
import com.davils.krypt.tls.fixture.clientConfiguration
import com.davils.krypt.tls.fixture.connect
import com.davils.krypt.tls.fixture.mutual
import com.davils.krypt.tls.fixture.serverConfiguration
import com.davils.krypt.tls.peer.Authorization
import com.davils.krypt.tls.peer.PeerAuthorizer
import com.davils.krypt.tls.peer.PeerIdentity
import com.davils.krypt.tls.peer.peerPolicy
import com.davils.krypt.tls.trust.TrustFailure
import com.davils.krypt.x509.extension.KeyPurposes
import com.davils.krypt.x509.name.GeneralName
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldBeNull
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import io.kotest.matchers.string.shouldNotContain
import io.kotest.matchers.types.shouldBeSameInstanceAs
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi

private fun failureOf(connection: Connection): TrustFailure? =
    connection.failures.firstNotNullOfOrNull { failure -> TrustFailure.of(failure) }

private fun only(id: String): PeerAuthorizer = peerPolicy { uri(id) }

private fun resumable(client: TlsContext, server: TlsContext): Connection {
    val connection = Connection(client = client.createEngine(HOST, PORT), server = server.createEngine())
    return connection.handshake()
}

private suspend fun serverOf(pki: Pki, id: String, configure: TlsConfigurationBuilder.() -> Unit = {}): TlsContext {
    val identity = pki.custom(listOf(SERVER_NAME, GeneralName.Uri(id))) {
        extendedKeyUsage(listOf(KeyPurposes.ServerAuth))
    }
    return TlsContext(serverConfiguration(pki, listOf(identity), configure))
}

class DerivedContextTest : FunSpec({
    test("a derived client admits only the peer its authorizer grants and shares the managers that rotate") {
        val pki = Pki.create()
        val base = TlsContext(clientConfiguration(pki))
        val derived = base.withAuthorizer(only(SPIFFE_ID))
        derived.keyManager.shouldBeSameInstanceAs(base.keyManager)
        derived.trustManager.anchors shouldBe base.trustManager.anchors
        base.authorizer.shouldBeNull()
        derived.authorizer.shouldNotBeNull()
        connect(client = derived, server = serverOf(pki, SPIFFE_ID)).isEstablished shouldBe true
        failureOf(connect(client = derived, server = serverOf(pki, FOREIGN_ID))) shouldBe TrustFailure.Unauthorized
        connect(client = base, server = serverOf(pki, FOREIGN_ID)).isEstablished shouldBe true
    }

    test("a derived client never admits a peer the context it was derived from refuses") {
        val pki = Pki.create()
        val base = TlsContext(clientConfiguration(pki) { authorizer = only(FOREIGN_ID) })
        val derived = base.withAuthorizer(PeerAuthorizer { Authorization.Granted })
        failureOf(connect(client = derived, server = serverOf(pki, SPIFFE_ID))) shouldBe TrustFailure.Unauthorized
        val narrowed = derived.withAuthorizer(only(SPIFFE_ID))
        failureOf(connect(client = narrowed, server = serverOf(pki, FOREIGN_ID))) shouldBe TrustFailure.Unauthorized
    }

    test("a failing authorizer of a derived client refuses the peer") {
        val pki = Pki.create()
        val derived = TlsContext(clientConfiguration(pki)).withAuthorizer(PeerAuthorizer { error("broken") })
        failureOf(connect(client = derived, server = serverOf(pki, SPIFFE_ID))) shouldBe TrustFailure.Unauthorized
    }

    test("rotating the anchors of the original decides the handshakes of every derived client") {
        val pki = Pki.create()
        val other = Pki.create("Other")
        val base = TlsContext(clientConfiguration(pki))
        val derived = base.withAuthorizer(only(SPIFFE_ID))
        val server = serverOf(pki, SPIFFE_ID)
        val established = connect(client = derived, server = server)
        established.isEstablished shouldBe true
        base.rotate(anchors = listOf(other.anchor))
        derived.trustManager.anchors shouldBe listOf(other.anchor)
        failureOf(connect(client = derived, server = server)) shouldBe TrustFailure.NoTrustedPath
        established.send(MESSAGE) shouldBe MESSAGE
    }

    test("rotating the identities of the original changes what every derived client presents") {
        val pki = Pki.create()
        val old = pki.identity(CertificateProfile.TlsClient, GeneralName.Uri(FOREIGN_ID))
        val new = pki.identity(CertificateProfile.TlsClient, GeneralName.Uri(FOREIGN_ID))
        val base = TlsContext(clientConfiguration(pki) { identities = listOf(old) })
        val derived = base.withAuthorizer(only(SPIFFE_ID))
        val server = serverOf(pki, SPIFFE_ID, mutual(ClientAuthentication.Required))
        val before = connect(client = derived, server = server)
        PeerIdentity.of(before.server.session).shouldNotBeNull().certificate shouldBe old.certificate
        base.rotate(identities = listOf(new))
        val after = connect(client = derived, server = server)
        PeerIdentity.of(after.server.session).shouldNotBeNull().certificate shouldBe new.certificate
    }

    test("no derived client resumes a session from before a rotation, so its authorizer decides again") {
        val pki = Pki.create()
        val decisions = AtomicInt(0)
        val counting = PeerAuthorizer {
            Authorization.Granted.takeIf { decisions.addAndFetch(1) > 0 } ?: Authorization.Denied
        }
        val base = TlsContext(clientConfiguration(pki))
        val derived = base.withAuthorizer(counting)
        val server = serverOf(pki, SPIFFE_ID)
        resumable(client = derived, server = server).isEstablished shouldBe true
        resumable(client = derived, server = server).isEstablished shouldBe true
        val beforeRotation = decisions.load()
        beforeRotation shouldBe 1
        base.rotate()
        resumable(client = derived, server = server).isEstablished shouldBe true
        decisions.load() shouldBe beforeRotation + 1
    }

    test("only a client derives, only the original rotates, and the text shows which context was derived") {
        val pki = Pki.create()
        val server = serverOf(pki, SPIFFE_ID)
        shouldThrow<IllegalStateException> { server.withAuthorizer(only(SPIFFE_ID)) }
        val base = TlsContext(clientConfiguration(pki))
        val derived = base.withAuthorizer(only(SPIFFE_ID))
        shouldThrow<IllegalStateException> { derived.rotate() }
        derived.toString() shouldContain "derived"
        base.toString() shouldNotContain "derived"
    }
})
