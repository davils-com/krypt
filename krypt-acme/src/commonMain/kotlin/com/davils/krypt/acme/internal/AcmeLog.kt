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

package com.davils.krypt.acme.internal

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.kore.kheck.LogLevel
import com.davils.kore.kheck.record.LogEventBuilder
import com.davils.krypt.acme.AcmeIdentifier
import com.davils.krypt.acme.AcmeMethod
import com.davils.krypt.acme.AcmeProblem
import com.davils.krypt.acme.AcmeProblemType
import com.davils.krypt.acme.AcmeStatus
import com.davils.krypt.acme.order.AcmeAuthorization
import com.davils.krypt.acme.order.AcmeChallenge
import com.davils.krypt.acme.order.AcmeOrder
import com.davils.krypt.acme.order.CertificateChain
import com.davils.krypt.core.Environment
import com.davils.krypt.core.telemetry.LogWriter
import com.davils.krypt.core.telemetry.failureType

private const val CATEGORY: String = "acme"
private const val METHOD_KEY: String = "http.request.method"
private const val ATTEMPT_KEY: String = "krypt.attempt"
private const val STATUS_KEY: String = "acme.status"
private const val IDENTIFIERS_KEY: String = "acme.identifiers"
private const val CHALLENGE_KEY: String = "acme.challenge.type"
private const val PROBLEM_KEY: String = "acme.problem.type"
private const val PROBLEM_STATUS_KEY: String = "acme.problem.status"
private const val DETAIL_KEY: String = "acme.problem.detail"
private const val IDENTIFIER_KEY: String = "acme.identifier"
private const val RETRY_AFTER_KEY: String = "acme.retry_after.seconds"
private const val SERIAL_KEY: String = "x509.serial"
private const val NOT_AFTER_KEY: String = "x509.not_after"
private const val FAILED: String = "The ACME transport failed after every attempt"
private const val RETRIED: String = "The ACME transport is tried again"
private const val CREATED: String = "The ACME order was created"
private const val SETTLED: String = "The ACME order reached a status"
private const val CHALLENGE_FAILED: String = "An ACME challenge failed"
private const val RATE_LIMITED: String = "The ACME server limits the rate"
private const val ISSUED: String = "The ACME server issued a certificate"
private const val MAXIMUM_DETAIL: Int = 256

private val SETTLED_STATUSES: Set<AcmeStatus> = setOf(AcmeStatus.Ready, AcmeStatus.Valid, AcmeStatus.Invalid)

internal class AcmeLog(environment: Environment) {
    private val writer = LogWriter(environment.logger, CATEGORY)

    fun retried(method: AcmeMethod, attempt: Int) {
        writer.write(LogLevel.Info) {
            field(name = METHOD_KEY, value = method.methodName)
            field(name = ATTEMPT_KEY, value = attempt)
            RETRIED
        }
    }

    fun transportFailed(method: AcmeMethod, cause: Throwable) {
        writer.write(LogLevel.Warn) {
            field(name = METHOD_KEY, value = method.methodName)
            failureType(cause)
            FAILED
        }
    }

    fun created(order: AcmeOrder) {
        writer.write(LogLevel.Info) {
            orderFields(order)
            CREATED
        }
    }

    fun read(order: AcmeOrder) {
        if (order.status !in SETTLED_STATUSES) return
        val level = LogLevel.Warn.takeIf { order.status == AcmeStatus.Invalid } ?: LogLevel.Info
        writer.write(level) {
            orderFields(order)
            order.error?.let { problem -> problemFields(problem) }
            SETTLED
        }
    }

    fun read(authorization: AcmeAuthorization) {
        val identifier = authorization.identifier
        authorization.challenges.forEach { challenge -> read(challenge = challenge, identifier = identifier) }
    }

    fun read(challenge: AcmeChallenge, identifier: AcmeIdentifier? = null) {
        if (challenge.status != AcmeStatus.Invalid) return
        writer.write(LogLevel.Warn) {
            field(name = CHALLENGE_KEY, value = challenge.type)
            identifier?.let { found -> field(name = IDENTIFIER_KEY, value = found.value) }
            challenge.error?.let { problem -> problemFields(problem) }
            CHALLENGE_FAILED
        }
    }

    fun refused(problem: AcmeProblem) {
        if (problem.kind != AcmeProblemType.RateLimited) return
        writer.write(LogLevel.Warn) {
            problemFields(problem)
            problem.retryAfter?.let { wait -> field(name = RETRY_AFTER_KEY, value = wait.inWholeSeconds) }
            RATE_LIMITED
        }
    }

    fun issued(chain: CertificateChain) {
        val leaf = chain.leaf
        writer.write(LogLevel.Info) {
            field(name = SERIAL_KEY, value = leaf.serialNumber.toString())
            field(name = NOT_AFTER_KEY, value = leaf.notAfter.toString())
            ISSUED
        }
    }

    private fun LogEventBuilder.orderFields(order: AcmeOrder) {
        field(name = STATUS_KEY, value = order.status.statusName)
        field(name = IDENTIFIERS_KEY, value = order.identifiers.size)
    }

    private fun LogEventBuilder.problemFields(problem: AcmeProblem) {
        field(name = PROBLEM_KEY, value = problem.type)
        problem.status?.let { status -> field(name = PROBLEM_STATUS_KEY, value = status) }
        problem.detail?.let { detail -> field(name = DETAIL_KEY, value = detail.take(MAXIMUM_DETAIL)) }
    }
}
