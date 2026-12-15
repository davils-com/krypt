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

import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import java.security.SecureRandom
import java.security.Signature

private val PROBE_CONTEXT: ByteArray = byteArrayOf(1)

internal class JcaContextEngine(private val jca: JcaInstances, private val random: SecureRandom) : ContextEngine {
    override suspend fun supportsContext(algorithm: SignatureAlgorithm): Boolean =
        algorithm.family == KeyFamily.MlDsa && jca.isAvailable { contextual(algorithm, PROBE_CONTEXT) }

    override suspend fun signWithContext(
        algorithm: SignatureAlgorithm,
        key: PrivateKey,
        data: ByteArray,
        context: ByteArray,
    ): ByteArray {
        key.checkAlive()
        val signed = refusing {
            val signature = contextual(algorithm, context)
            signature.initSign(jca.privateKey(key), random)
            signature.update(data)
            signature.sign()
        }
        return signed ?: throw platformRefusal()
    }

    override suspend fun verifyWithContext(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        data: ByteArray,
        signature: ByteArray,
        context: ByteArray,
    ): Boolean {
        val isValid = refusing {
            val verifier = contextual(algorithm, context)
            verifier.initVerify(jca.publicKey(key))
            verifier.update(data)
            verifier.verify(signature)
        }
        return isValid == true
    }

    private fun contextual(algorithm: SignatureAlgorithm, context: ByteArray): Signature {
        val signature = jca.signature(algorithm)
        val specification = JcaContexts.specificationOf(signature, context)
            ?: throw UnsupportedAlgorithmException(algorithm.algorithmName)
        signature.setParameter(specification)
        return signature
    }
}
