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

package com.davils.krypt.ocsp.internal

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.kore.kheck.LogLevel
import com.davils.krypt.core.Environment
import com.davils.krypt.core.telemetry.LogWriter
import com.davils.krypt.core.telemetry.failureType

private const val CATEGORY: String = "ocsp"
private const val FAILED: String = "The OCSP response source failed"
private const val UNUSABLE: String = "The OCSP response source returned no usable response"

internal class OcspLog(environment: Environment) {
    private val writer = LogWriter(environment.logger, CATEGORY)

    fun sourceFailed(cause: Throwable) {
        writer.write(LogLevel.Warn) {
            failureType(cause)
            FAILED
        }
    }

    fun unusable() {
        writer.write(LogLevel.Info) { UNUSABLE }
    }
}
