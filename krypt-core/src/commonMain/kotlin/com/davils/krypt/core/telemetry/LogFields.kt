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

package com.davils.krypt.core.telemetry

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.kore.kheck.record.LogEventBuilder

private const val ANONYMOUS: String = "<anonymous>"
private const val GENERATED_PREFIX: Char = '<'

/**
 * The field key `krypt.component` of the log records of krypt. Internal to the krypt modules: it may change in any
 * release.
 *
 * @since 2.0.0
 */
@DavilsInternal
public const val COMPONENT_KEY: String = "krypt.component"

/**
 * The field key `krypt.event` of the log records of krypt. Internal to the krypt modules: it may change in any
 * release.
 *
 * @since 2.0.0
 */
@DavilsInternal
public const val EVENT_KEY: String = "krypt.event"

/**
 * The field key `krypt.algorithm` of the log records of krypt. Internal to the krypt modules: it may change in any
 * release.
 *
 * @since 2.0.0
 */
@DavilsInternal
public const val ALGORITHM_KEY: String = "krypt.algorithm"

/**
 * The field key `krypt.use` of the log records of krypt. Internal to the krypt modules: it may change in any release.
 *
 * @since 2.0.0
 */
@DavilsInternal
public const val USE_KEY: String = "krypt.use"

/**
 * The field key `krypt.backend` of the log records of krypt. Internal to the krypt modules: it may change in any
 * release.
 *
 * @since 2.0.0
 */
@DavilsInternal
public const val BACKEND_KEY: String = "krypt.backend"

/**
 * The field key `krypt.key.id` of the log records of krypt. Internal to the krypt modules: it may change in any
 * release.
 *
 * @since 2.0.0
 */
@DavilsInternal
public const val KEY_ID_KEY: String = "krypt.key.id"

/**
 * The field key `krypt.action` of the log records of krypt. Internal to the krypt modules: it may change in any
 * release.
 *
 * @since 2.0.0
 */
@DavilsInternal
public const val ACTION_KEY: String = "krypt.action"

internal const val OUTCOME_KEY: String = "krypt.outcome"

internal const val FAILURE_TYPE_KEY: String = "error.type"

/**
 * Writes the type of a failure, never its message, which may carry data of the caller. Internal to the krypt modules:
 * it may change in any release.
 *
 * @param cause the failure.
 * @since 2.0.0
 */
@DavilsInternal
public fun LogEventBuilder.failureType(cause: Throwable) {
    field(name = FAILURE_TYPE_KEY, value = typeNameOf(cause))
}

internal fun typeNameOf(value: Any): String {
    val name = value::class.simpleName ?: return ANONYMOUS
    return name.takeUnless { found -> found.startsWith(GENERATED_PREFIX) } ?: ANONYMOUS
}
