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

package com.davils.krypt.primitive.internal

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.kore.kheck.LogLevel
import com.davils.krypt.core.Environment
import com.davils.krypt.core.policy.AlgorithmUse
import com.davils.krypt.core.telemetry.ALGORITHM_KEY
import com.davils.krypt.core.telemetry.BACKEND_KEY
import com.davils.krypt.core.telemetry.LogWriter
import com.davils.krypt.core.telemetry.USE_KEY

private const val CATEGORY: String = "primitive"
private const val PLATFORM_KEY: String = "krypt.platform"
private const val CHOSEN: String = "krypt runs its primitives on a backend of the platform"
private const val UNAVAILABLE: String = "An algorithm is not available on this platform"
private const val REFUSED: String = "The crypto policy refused an operation"
private const val POST_QUANTUM_KEY: String = "krypt.post_quantum"
private const val HINT_KEY: String = "krypt.hint"
private const val CLASSICAL_HINT: String = "A classical asymmetric algorithm, which a quantum computer would break: " +
    "PostQuantum and Cnsa2 refuse it for anything new, Modern runs it when named and Compatible defaults to it"

private val LEVELS: Map<Boolean, LogLevel> = mapOf(false to LogLevel.Info, true to LogLevel.Warn)

internal class PrimitiveLog(environment: Environment) {
    private val writer = LogWriter(environment.logger, CATEGORY)

    fun chosen(backend: Backend) {
        writer.write(LogLevel.Info) {
            field(name = BACKEND_KEY, value = backend.name)
            field(name = PLATFORM_KEY, value = backend.platform)
            CHOSEN
        }
    }

    fun unavailable(subject: String, isPostQuantum: Boolean, hint: String?) {
        val level = LEVELS.getValue(isPostQuantum)
        writer.write(level) {
            field(name = ALGORITHM_KEY, value = subject)
            field(name = POST_QUANTUM_KEY, value = isPostQuantum.toString())
            hint?.let { text -> field(name = HINT_KEY, value = text) }
            UNAVAILABLE
        }
    }

    fun refused(subject: String, use: AlgorithmUse, isClassical: Boolean = false) {
        writer.write(LogLevel.Warn) {
            field(name = ALGORITHM_KEY, value = subject)
            field(name = USE_KEY, value = use.name)
            if (isClassical) field(name = HINT_KEY, value = CLASSICAL_HINT)
            REFUSED
        }
    }
}
