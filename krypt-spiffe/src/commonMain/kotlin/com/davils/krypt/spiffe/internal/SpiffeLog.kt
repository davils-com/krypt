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

package com.davils.krypt.spiffe.internal

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.kore.kheck.LogLevel
import com.davils.krypt.core.Environment
import com.davils.krypt.core.telemetry.LogThrottle
import com.davils.krypt.core.telemetry.LogWriter
import com.davils.krypt.spiffe.TrustDomain
import com.davils.krypt.spiffe.bundle.BundleFailure
import com.davils.krypt.spiffe.bundle.TrustBundle
import com.davils.krypt.spiffe.jwt.JwtSvidFailure
import com.davils.krypt.spiffe.source.SourceFailure
import com.davils.krypt.spiffe.x509.X509SvidFailure

private const val CATEGORY: String = "spiffe"
private const val FAILURE_KEY: String = "spiffe.failure"
private const val TRUST_DOMAIN_KEY: String = "spiffe.trust_domain"
private const val SEQUENCE_KEY: String = "spiffe.sequence"
private const val X509_KEY: String = "spiffe.x509_authorities"
private const val JWT_KEY: String = "spiffe.jwt_authorities"
private const val JWT_REFUSED: String = "A JWT-SVID was refused"
private const val X509_REFUSED: String = "An X.509-SVID was refused"
private const val BUNDLE_REFUSED: String = "A SPIFFE bundle was refused"
private const val UPDATE_REFUSED: String = "An update of the SVIDs and bundles was refused"
private const val BUNDLE_ACCEPTED: String = "A SPIFFE bundle was accepted"
private const val JWT_PREFIX: String = "jwt."
private const val X509_PREFIX: String = "x509."
private const val BUNDLE_PREFIX: String = "bundle."
private const val SOURCE_PREFIX: String = "source."

internal class SpiffeLog(environment: Environment) {
    private val writer = LogWriter(environment.logger, CATEGORY)

    private val throttle = LogThrottle(writer = writer, clock = environment.clock)

    fun refused(failure: JwtSvidFailure) {
        throttle.write(category = JWT_PREFIX + failure.name, level = LogLevel.Warn) {
            field(name = FAILURE_KEY, value = failure.name)
            JWT_REFUSED
        }
    }

    fun refused(failure: X509SvidFailure) {
        throttle.write(category = X509_PREFIX + failure.name, level = LogLevel.Warn) {
            field(name = FAILURE_KEY, value = failure.name)
            X509_REFUSED
        }
    }

    fun refused(failure: BundleFailure, trustDomain: TrustDomain?) {
        throttle.write(category = BUNDLE_PREFIX + failure.name, level = LogLevel.Warn) {
            field(name = FAILURE_KEY, value = failure.name)
            trustDomain?.let { found -> field(name = TRUST_DOMAIN_KEY, value = found.name) }
            BUNDLE_REFUSED
        }
    }

    fun refused(failure: SourceFailure) {
        throttle.write(category = SOURCE_PREFIX + failure.name, level = LogLevel.Warn) {
            field(name = FAILURE_KEY, value = failure.name)
            UPDATE_REFUSED
        }
    }

    fun accepted(bundle: TrustBundle) {
        writer.write(LogLevel.Info) {
            field(name = TRUST_DOMAIN_KEY, value = bundle.trustDomain.name)
            bundle.sequence?.let { sequence -> field(name = SEQUENCE_KEY, value = sequence) }
            field(name = X509_KEY, value = bundle.x509Authorities.size)
            field(name = JWT_KEY, value = bundle.jwtAuthorities.size)
            BUNDLE_ACCEPTED
        }
    }
}
