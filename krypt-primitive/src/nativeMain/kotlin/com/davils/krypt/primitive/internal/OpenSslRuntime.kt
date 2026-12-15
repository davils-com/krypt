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

@file:OptIn(ExperimentalForeignApi::class)

package com.davils.krypt.primitive.internal

import com.davils.krypt.primitive.CryptoException
import com.davils.krypt.primitive.internal.openssl.OPENSSL_VERSION
import com.davils.krypt.primitive.internal.openssl.OPENSSL_version_major
import com.davils.krypt.primitive.internal.openssl.OpenSSL_version
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.toKString

internal object OpenSslRuntime {
    private const val MINIMUM_MAJOR: UInt = 3u

    val version: String
        get() {
            val text = OpenSSL_version(OPENSSL_VERSION)
            return text?.toKString().orEmpty()
        }

    fun requireModern() {
        if (OPENSSL_version_major() >= MINIMUM_MAJOR) return
        throw CryptoException("krypt needs libcrypto 3.0 or newer and found $version")
    }
}
