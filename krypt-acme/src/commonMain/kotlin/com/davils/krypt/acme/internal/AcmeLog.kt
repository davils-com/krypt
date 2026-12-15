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
import com.davils.krypt.acme.AcmeMethod
import com.davils.krypt.core.Environment
import com.davils.krypt.core.telemetry.LogWriter
import com.davils.krypt.core.telemetry.failureType

private const val CATEGORY: String = "acme"
private const val METHOD_KEY: String = "http.request.method"
private const val FAILED: String = "The ACME transport failed"
private const val RETRIED: String = "The ACME transport is tried again"
private const val ATTEMPT_KEY: String = "krypt.attempt"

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
}
