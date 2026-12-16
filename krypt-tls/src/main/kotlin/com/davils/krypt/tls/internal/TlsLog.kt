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

package com.davils.krypt.tls.internal

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.kore.kheck.LogLevel
import com.davils.kore.kheck.record.LogEventBuilder
import com.davils.krypt.core.Environment
import com.davils.krypt.core.telemetry.LogThrottle
import com.davils.krypt.core.telemetry.LogWriter
import com.davils.krypt.keystore.Identity
import com.davils.krypt.tls.TlsRole
import com.davils.krypt.tls.trust.TrustFailure
import com.davils.krypt.x509.Certificate
import com.davils.krypt.x509.name.GeneralName

private const val CATEGORY: String = "tls"
private const val ROLE_KEY: String = "tls.peer.role"
private const val FAILURE_KEY: String = "tls.failure"
private const val SUBJECT_KEY: String = "x509.subject"
private const val NOT_AFTER_KEY: String = "x509.not_after"
private const val SPIFFE_KEY: String = "spiffe.id"
private const val ANCHORS_KEY: String = "krypt.anchors"
private const val SPIFFE_SCHEME: String = "spiffe://"
private const val IDENTITY_PLACED: String = "A TLS identity was put in place"
private const val ANCHORS_REPLACED: String = "The TLS trust anchors were replaced"
private const val REFUSED: String = "A TLS peer was refused"

internal class TlsLog(environment: Environment) {
    private val writer = LogWriter(environment.logger, CATEGORY)

    private val throttle = LogThrottle(writer = writer, clock = environment.clock)

    fun identities(identities: List<Identity>) {
        identities.forEach { identity ->
            writer.write(LogLevel.Info) {
                certificateFields(identity.certificate)
                IDENTITY_PLACED
            }
        }
    }

    fun anchors(count: Int) {
        writer.write(LogLevel.Info) {
            field(name = ANCHORS_KEY, value = count)
            ANCHORS_REPLACED
        }
    }

    fun refused(peer: TlsRole, failure: TrustFailure) {
        throttle.write(category = failure.name, level = LogLevel.Warn) {
            field(name = ROLE_KEY, value = peer.name)
            field(name = FAILURE_KEY, value = failure.name)
            REFUSED
        }
    }

    fun unauthorized(peer: TlsRole, certificate: Certificate) {
        throttle.write(category = TrustFailure.Unauthorized.name, level = LogLevel.Warn) {
            field(name = ROLE_KEY, value = peer.name)
            field(name = FAILURE_KEY, value = TrustFailure.Unauthorized.name)
            certificateFields(certificate)
            REFUSED
        }
    }

    private fun LogEventBuilder.certificateFields(certificate: Certificate) {
        field(name = SUBJECT_KEY, value = certificate.subject.rfc4514())
        spiffeIdOf(certificate)?.let { id -> field(name = SPIFFE_KEY, value = id) }
        field(name = NOT_AFTER_KEY, value = certificate.notAfter.toString())
    }

    private fun spiffeIdOf(certificate: Certificate): String? {
        val uris = certificate.extensions.subjectAlternativeNames.filterIsInstance<GeneralName.Uri>()
        return uris.firstOrNull { name -> name.uri.startsWith(SPIFFE_SCHEME) }?.uri
    }
}
