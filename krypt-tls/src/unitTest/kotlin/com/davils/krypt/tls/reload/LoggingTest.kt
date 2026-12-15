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

package com.davils.krypt.tls.reload

import com.davils.kore.core.outcome.Outcome
import com.davils.krypt.authority.profile.CertificateProfile
import com.davils.krypt.core.environment
import com.davils.krypt.keystore.material.IdentitySpec
import com.davils.krypt.keystore.material.MaterialFailure
import com.davils.krypt.keystore.material.MaterialLoader
import com.davils.krypt.keystore.material.MaterialRef
import com.davils.krypt.primitive.Crypto
import com.davils.krypt.testing.RecordingLogger
import com.davils.krypt.tls.TlsContext
import com.davils.krypt.tls.TlsRole
import com.davils.krypt.tls.fixture.MemorySource
import com.davils.krypt.tls.fixture.Pki
import com.davils.krypt.tls.fixture.SERVER_NAME
import com.davils.krypt.tls.tls
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.booleans.shouldBeFalse
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe

private const val EVENT_SENT: String = "A component of krypt sent an event"
private const val PEM_BOUNDARY: String = "-----"

class LoggingTest : FunSpec({
    test("a reload is written with its action, generation and failure, never with the key") {
        val logger = RecordingLogger()
        val logged = Crypto(environment { this.logger = logger })
        val pki = Pki.create()
        val first = pki.identity(CertificateProfile.TlsServer, SERVER_NAME)
        val second = pki.identity(CertificateProfile.TlsServer, SERVER_NAME)
        val configuration = tls(TlsRole.Server, logged) {
            identities = listOf(first)
            trust { anchors = listOf(pki.anchor) }
        }
        val source = MemorySource()
        source.put(second)
        val reloader = MaterialReloader(
            context = TlsContext(configuration),
            loader = MaterialLoader(logged, source),
            identities = listOf(
                IdentitySpec.PemBundle(
                    certificates = MaterialRef(MemorySource.CERTIFICATE),
                    key = MaterialRef(MemorySource.KEY),
                ),
            ),
            anchors = emptyList(),
        )
        reloader.reload() shouldBe Outcome.Success(1L)
        source.remove(MemorySource.KEY)
        reloader.reload() shouldBe Outcome.Failure(MaterialFailure.Missing)
        val records = logger.of(EVENT_SENT).filter { record -> record.text("krypt.component") == "tls" }
        records.map { record -> record.text("krypt.action") } shouldContainExactly
            listOf(ReloadAction.Reloaded.name, ReloadAction.Failed.name)
        records.map { record -> record.text("krypt.failure") } shouldContainExactly
            listOf(null, MaterialFailure.Missing.name)
        val pem = logged.keys.encodePem(second.privateKey)
        val body = pem.lines().filterNot { line -> line.isBlank() || line.startsWith(PEM_BOUNDARY) }
        body.forEach { line -> logger.reveals(line).shouldBeFalse() }
    }
})
