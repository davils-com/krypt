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

@file:OptIn(ExperimentalForeignApi::class, ExperimentalNativeApi::class)

package com.davils.krypt.primitive.internal

import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.primitive.internal.openssl.EVP_DigestFinal_ex
import com.davils.krypt.primitive.internal.openssl.EVP_DigestInit_ex2
import com.davils.krypt.primitive.internal.openssl.EVP_DigestUpdate
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.usePinned
import kotlin.experimental.ExperimentalNativeApi
import kotlin.native.ref.Cleaner
import kotlin.native.ref.createCleaner

internal class OpenSslDigest(private val algorithm: DigestAlgorithm) : IncrementalDigest {
    private val handles: DigestHandles = DigestHandles.of(algorithm)

    val cleaner: Cleaner = createCleaner(handles) { owned -> owned.free() }

    override fun update(bytes: ByteArray, offset: Int, length: Int) {
        val isInside = offset >= 0 && length >= 0 && offset <= bytes.size - length
        require(isInside) { "The range lies outside the bytes" }
        if (length == 0) return
        bytes.usePinned { pinned ->
            succeeded(EVP_DigestUpdate(handles.context, pinned.at(offset), length.toULong()), "update a digest")
        }
    }

    override fun finish(): ByteArray {
        val output = ByteArray(algorithm.outputBytes)
        output.pinnedBytes { bytes -> succeeded(EVP_DigestFinal_ex(handles.context, bytes, null), "finish a digest") }
        succeeded(EVP_DigestInit_ex2(handles.context, handles.digest, null), "start a digest")
        return output
    }

    fun <R> use(block: (OpenSslDigest) -> R): R = try {
        block(this)
    } finally {
        handles.free()
    }
}
