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

package com.davils.krypt.primitive.internal

import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey

internal class ContextBoundBackend(private val delegate: Backend) : Backend by delegate {
    override suspend fun supportsContext(algorithm: SignatureAlgorithm): Boolean = delegate.supports(algorithm)

    override suspend fun signWithContext(
        algorithm: SignatureAlgorithm,
        key: PrivateKey,
        data: ByteArray,
        context: ByteArray,
    ): ByteArray = delegate.sign(algorithm = algorithm, key = key, data = bound(context = context, data = data))

    override suspend fun verifyWithContext(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        data: ByteArray,
        signature: ByteArray,
        context: ByteArray,
    ): Boolean = delegate.verify(
        algorithm = algorithm,
        key = key,
        data = bound(context = context, data = data),
        signature = signature,
    )

    private fun bound(context: ByteArray, data: ByteArray): ByteArray =
        byteArrayOf(context.size.toByte()) + context + data
}
