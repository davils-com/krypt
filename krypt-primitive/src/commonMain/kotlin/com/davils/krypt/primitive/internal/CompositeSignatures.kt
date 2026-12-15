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
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import kotlinx.io.bytestring.encodeToByteString

internal class CompositeSignatures(private val platform: Backend) {
    suspend fun sign(composite: Composite, key: PrivateKey, data: ByteArray): ByteArray {
        val message = messageOf(composite, data)
        val (postQuantumKey, traditionalKey) = CompositeKeys.privateComponentsOf(composite, key)
        return try {
            val postQuantum = platform.signWithContext(
                algorithm = composite.postQuantumSignature,
                key = postQuantumKey,
                data = message,
                context = composite.label.toByteArray(),
            )
            val traditional = platform.sign(composite.traditionalSignature, traditionalKey, message)
            val isEcdsa = composite.traditional.family == KeyFamily.Ec
            postQuantum + (EcdsaSignatures.derOf(traditional).takeIf { isEcdsa } ?: traditional)
        } finally {
            postQuantumKey.destroy()
            traditionalKey.destroy()
        }
    }

    suspend fun verify(composite: Composite, key: PublicKey, data: ByteArray, signature: ByteArray): Boolean {
        val components = CompositeKeys.publicComponentsOf(composite, key)
        val split = composite.postQuantumOutputBytes
        val isSized = signature.size > split
        if (components == null || !isSized) return false
        val message = messageOf(composite, data)
        val postQuantum = signature.copyOfRange(fromIndex = 0, toIndex = split)
        val traditional = traditionalOf(composite, signature.copyOfRange(fromIndex = split, toIndex = signature.size))
        val isPostQuantumValid = platform.verifyWithContext(
            algorithm = composite.postQuantumSignature,
            key = components.first,
            data = message,
            signature = postQuantum,
            context = composite.label.toByteArray(),
        )
        val isTraditionalValid = traditional != null &&
            platform.verify(
                algorithm = composite.traditionalSignature,
                key = components.second,
                data = message,
                signature = traditional,
            )
        return isPostQuantumValid and isTraditionalValid
    }

    private suspend fun messageOf(composite: Composite, data: ByteArray): ByteArray {
        val hashed = platform.digest(composite.digest, data)
        return PREFIX + composite.label.toByteArray() + byteArrayOf(0) + hashed
    }

    private fun traditionalOf(composite: Composite, signature: ByteArray): ByteArray? {
        val curve = composite.traditional.curve ?: return signature
        return EcdsaSignatures.rawOf(der = signature, fieldBytes = curve.fieldBytes)
    }

    private companion object {
        val PREFIX: ByteArray = "CompositeAlgorithmSignatures2025".encodeToByteString().toByteArray()
    }
}
