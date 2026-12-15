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

@file:OptIn(ExperimentalForeignApi::class, ExperimentalAtomicApi::class)

package com.davils.krypt.primitive.internal

import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.internal.openssl.EVP_DigestInit_ex2
import com.davils.krypt.primitive.internal.openssl.EVP_MD
import com.davils.krypt.primitive.internal.openssl.EVP_MD_CTX
import com.davils.krypt.primitive.internal.openssl.EVP_MD_CTX_free
import com.davils.krypt.primitive.internal.openssl.EVP_MD_CTX_new
import com.davils.krypt.primitive.internal.openssl.EVP_MD_fetch
import com.davils.krypt.primitive.internal.openssl.EVP_MD_free
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlin.concurrent.atomics.AtomicBoolean
import kotlin.concurrent.atomics.ExperimentalAtomicApi

internal class DigestHandles private constructor(val digest: CPointer<EVP_MD>, val context: CPointer<EVP_MD_CTX>) {
    private val isFreed: AtomicBoolean = AtomicBoolean(false)

    fun free() {
        if (!isFreed.compareAndSet(expectedValue = false, newValue = true)) return
        EVP_MD_CTX_free(context)
        EVP_MD_free(digest)
    }

    companion object {
        fun of(algorithm: DigestAlgorithm): DigestHandles {
            val digest = EVP_MD_fetch(null, OpenSslNames.digest(algorithm), null)
                ?: throw UnsupportedAlgorithmException(algorithm.algorithmName)
            val context = EVP_MD_CTX_new() ?: run {
                EVP_MD_free(digest)
                refuse("start a digest")
            }
            val handles = DigestHandles(digest = digest, context = context)
            val started = EVP_DigestInit_ex2(context, digest, null)
            if (started <= 0) handles.free()
            succeeded(started, "start a digest")
            return handles
        }
    }
}
