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

@file:OptIn(ExperimentalWasmJsInterop::class)

package com.davils.krypt.primitive.internal

import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey

internal class WebCryptoSignatures : ContextEngine {
    override suspend fun supportsContext(algorithm: SignatureAlgorithm): Boolean =
        algorithm.family == KeyFamily.MlDsa && WebCryptoProbes.supports(algorithm)

    override suspend fun signWithContext(
        algorithm: SignatureAlgorithm,
        key: PrivateKey,
        data: ByteArray,
        context: ByteArray,
    ): ByteArray = signWith(algorithm = algorithm, key = key, data = data, parameters = contextOf(algorithm, context))

    override suspend fun verifyWithContext(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        data: ByteArray,
        signature: ByteArray,
        context: ByteArray,
    ): Boolean = verifyWith(
        algorithm = algorithm,
        key = key,
        data = data,
        signature = signature,
        parameters = contextOf(algorithm, context),
    )

    private fun contextOf(algorithm: SignatureAlgorithm, context: ByteArray): JsAny {
        val name = WebCryptoNames.signatureKey(algorithm)
            ?: throw UnsupportedAlgorithmException(algorithm.algorithmName)
        return contextParameters(name, JsBytes.toJs(context))
    }

    suspend fun signWith(
        algorithm: SignatureAlgorithm,
        key: PrivateKey,
        data: ByteArray,
        parameters: JsAny,
    ): ByteArray {
        val import = KeyImport(
            name = "sign:${algorithm.name}",
            algorithm = WebCryptoParameters.signatureImport(algorithm, key.curve),
            usages = "sign",
        )
        key.checkAlive()
        val signed = attempt {
            val cryptoKey = WebCryptoKeys.private(key, import)
            JsBytes.withJs(data) { input -> sign(parameters, cryptoKey, input).settled() }
        }
        return JsBytes.fromJs(signed ?: throw platformRefusal())
    }

    suspend fun verifyWith(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        data: ByteArray,
        signature: ByteArray,
        parameters: JsAny,
    ): Boolean {
        val import = KeyImport(
            name = "verify:${algorithm.name}",
            algorithm = WebCryptoParameters.signatureImport(algorithm, key.curve),
            usages = "verify",
        )
        val result = attempt {
            val cryptoKey = WebCryptoKeys.public(key, import)
            JsBytes.withJs(data) { input -> verify(parameters, cryptoKey, JsBytes.toJs(signature), input).settled() }
        }
        return result?.toBoolean() == true
    }
}
