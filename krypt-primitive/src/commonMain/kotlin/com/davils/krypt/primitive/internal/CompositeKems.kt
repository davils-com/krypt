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

import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import kotlinx.io.bytestring.ByteString

internal class CompositeKems(private val platform: Backend) {
    suspend fun encapsulate(composite: Composite, publicKey: PublicKey): Pair<ByteArray, ByteArray> {
        val components = CompositeKeys.publicComponentsOf(composite, publicKey)
        val (recipient, traditionalKey) = requireNotNull(components) { "The composite public key is malformed" }
        val (postQuantumSecret, postQuantumCiphertext) = platform.encapsulate(composite.postQuantumKem, recipient)
        val ephemeral = platform.generate(composite.traditional)
        val traditionalCiphertext = ephemeral.publicKey.raw.toByteArray()
        val traditionalSecret = platform.agree(composite.traditionalAgreement, ephemeral.privateKey, traditionalKey)
        ephemeral.privateKey.destroy()
        if (traditionalSecret == null) {
            postQuantumSecret.fill(0)
            throw platformRefusal()
        }
        return try {
            val secret = combine(
                composite = composite,
                postQuantum = postQuantumSecret,
                traditional = traditionalSecret,
                ciphertext = traditionalCiphertext,
                publicKey = traditionalKey.raw,
            )
            secret to postQuantumCiphertext + traditionalCiphertext
        } finally {
            postQuantumSecret.fill(0)
            traditionalSecret.fill(0)
        }
    }

    suspend fun decapsulate(composite: Composite, privateKey: PrivateKey, encapsulated: ByteArray): ByteArray? {
        val owner = privateKey.publicKey?.let { key -> CompositeKeys.publicComponentsOf(composite, key) }
        val components = requireNotNull(owner) { "A composite ML-KEM key decapsulates only with its public key" }
        val traditionalKey = components.second
        val split = composite.postQuantumOutputBytes
        val isSized = encapsulated.size == split + composite.traditionalPublicBytes
        if (!isSized) return null
        val traditionalCiphertext = encapsulated.copyOfRange(fromIndex = split, toIndex = encapsulated.size)
        val ephemeral = CompositeKeys.traditionalPublicOf(composite, ByteString(traditionalCiphertext))
        val (recipient, traditionalRecipient) = CompositeKeys.privateComponentsOf(composite, privateKey)
        val postQuantumCiphertext = encapsulated.copyOfRange(fromIndex = 0, toIndex = split)
        val postQuantumSecret = platform.decapsulate(composite.postQuantumKem, recipient, postQuantumCiphertext)
        val traditionalSecret = ephemeral?.let { key ->
            platform.agree(composite.traditionalAgreement, traditionalRecipient, key)
        }
        recipient.destroy()
        traditionalRecipient.destroy()
        val secret = combinedOrNull(
            composite = composite,
            postQuantum = postQuantumSecret,
            traditional = traditionalSecret,
            ciphertext = traditionalCiphertext,
            publicKey = traditionalKey.raw,
        )
        postQuantumSecret?.fill(0)
        traditionalSecret?.fill(0)
        return secret
    }

    private suspend fun combinedOrNull(
        composite: Composite,
        postQuantum: ByteArray?,
        traditional: ByteArray?,
        ciphertext: ByteArray,
        publicKey: ByteString,
    ): ByteArray? {
        if (postQuantum == null || traditional == null) return null
        return combine(
            composite = composite,
            postQuantum = postQuantum,
            traditional = traditional,
            ciphertext = ciphertext,
            publicKey = publicKey,
        )
    }

    private suspend fun combine(
        composite: Composite,
        postQuantum: ByteArray,
        traditional: ByteArray,
        ciphertext: ByteArray,
        publicKey: ByteString,
    ): ByteArray {
        val input = postQuantum + traditional + ciphertext + publicKey.toByteArray() + composite.label.toByteArray()
        return try {
            platform.digest(composite.digest, input)
        } finally {
            input.fill(0)
        }
    }
}
