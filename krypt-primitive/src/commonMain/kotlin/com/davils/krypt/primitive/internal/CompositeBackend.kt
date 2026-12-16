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

import com.davils.krypt.core.algorithm.Algorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.key.KeyPair
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey

internal class CompositeBackend(private val delegate: Backend) : Backend by delegate {
    private val signatures: CompositeSignatures = CompositeSignatures(delegate)

    private val kems: CompositeKems = CompositeKems(delegate)

    override suspend fun supports(algorithm: Algorithm): Boolean {
        val composite = Composite.of(algorithm) ?: return delegate.supports(algorithm)
        val hasComponents = composite.components.all { component -> delegate.supports(component) }
        val hasKeys = delegate.supports(composite.postQuantum) && delegate.supports(composite.traditional)
        val hasContext = !composite.isSignature || delegate.supportsContext(composite.postQuantumSignature)
        return hasComponents && hasKeys && hasContext
    }

    override suspend fun supports(type: KeyType): Boolean {
        val composite = Composite.of(type) ?: return delegate.supports(type)
        return delegate.supports(composite.postQuantum) && delegate.supports(composite.traditional)
    }

    override suspend fun generate(type: KeyType): KeyPair {
        val composite = Composite.of(type) ?: return delegate.generate(type)
        val postQuantum = delegate.generate(composite.postQuantum)
        val traditional = delegate.generate(composite.traditional)
        return try {
            CompositeKeys.compose(composite = composite, postQuantum = postQuantum, traditional = traditional)
        } finally {
            postQuantum.privateKey.destroy()
            traditional.privateKey.destroy()
        }
    }

    override suspend fun sign(algorithm: SignatureAlgorithm, key: PrivateKey, data: ByteArray): ByteArray {
        val composite = Composite.of(algorithm) ?: return delegate.sign(algorithm, key, data)
        return signatures.sign(composite = composite, key = key, data = data)
    }

    override suspend fun verify(
        algorithm: SignatureAlgorithm,
        key: PublicKey,
        data: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val composite = Composite.of(algorithm)
            ?: return delegate.verify(algorithm = algorithm, key = key, data = data, signature = signature)
        return signatures.verify(composite = composite, key = key, data = data, signature = signature)
    }

    override suspend fun encapsulate(algorithm: KemAlgorithm, publicKey: PublicKey): Pair<ByteArray, ByteArray> {
        val composite = Composite.of(algorithm) ?: return delegate.encapsulate(algorithm, publicKey)
        return kems.encapsulate(composite = composite, publicKey = publicKey)
    }

    override suspend fun decapsulate(
        algorithm: KemAlgorithm,
        privateKey: PrivateKey,
        encapsulated: ByteArray,
    ): ByteArray? {
        val composite = Composite.of(algorithm) ?: return delegate.decapsulate(algorithm, privateKey, encapsulated)
        return kems.decapsulate(composite = composite, privateKey = privateKey, encapsulated = encapsulated)
    }

    suspend fun hintFor(algorithm: Algorithm): String? {
        if (!algorithm.isPostQuantum) return null
        val composite = Composite.of(algorithm)?.takeIf { found -> found.isSignature }
        val pure = composite?.postQuantumSignature
        val isContextMissing = pure != null && delegate.supports(pure) && !delegate.supportsContext(pure)
        val isSlhDsa = algorithm in SLH_DSA
        return SLH_DSA_HINT.takeIf { isSlhDsa } ?: CONTEXT_HINT.takeIf { isContextMissing } ?: POST_QUANTUM_HINT
    }

    private companion object {
        val SLH_DSA: Set<Algorithm> = SlhDsaSets.TYPES.mapTo(mutableSetOf()) { type -> SlhDsaSets.algorithmOf(type) }

        const val SLH_DSA_HINT: String = "SLH-DSA of FIPS 205 runs on Kotlin/Native with OpenSSL 3.5 or newer and " +
            "on the JVM only with a provider that offers it, which the providers of the JDK do not; name such a " +
            "provider with provider(...) on the environment, or choose ML-DSA, which the JDK offers; no browser " +
            "offers SLH-DSA"

        const val CONTEXT_HINT: String = "composite ML-DSA needs ML-DSA with a context string of FIPS 204, and the " +
            "provider here signs ML-DSA only with an empty context, as the providers of the JDK do; name a provider " +
            "that takes a context with provider(...) on the environment, or choose ML-DSA-87 on its own"

        const val POST_QUANTUM_HINT: String = "this platform offers no post-quantum algorithm of this kind, as no " +
            "browser does today; krypt never falls back to a traditional algorithm on its own, so choose one " +
            "explicitly or use the Compatible profile, whose defaults are traditional"
    }
}
