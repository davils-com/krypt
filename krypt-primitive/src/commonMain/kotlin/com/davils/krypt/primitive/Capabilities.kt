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

package com.davils.krypt.primitive

import com.davils.krypt.core.algorithm.Algorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.core.policy.CryptoPolicy
import com.davils.krypt.primitive.internal.CompositeBackend
import com.davils.krypt.primitive.internal.PrimitiveLog
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * What the running platform and the configured provider can do, asked once and remembered for this [Crypto].
 *
 * The answer describes the platform, not the policy: an algorithm can be available and still be forbidden. On the
 * JVM it depends on the JDK and the provider; on WebAssembly on the WebCrypto of the host, so a recent Node.js offers
 * more than an older browser; on Kotlin/Native on the libcrypto of OpenSSL it loads, so ML-DSA and ML-KEM need
 * OpenSSL 3.5 or newer. A capability is probed by trying the algorithm, never guessed from a version.
 *
 * @since 1.0.0
 */
public class Capabilities internal constructor(
    private val backend: CompositeBackend,
    private val log: PrimitiveLog,
    private val policy: CryptoPolicy,
) {
    private val lock = Mutex()
    private val algorithms = mutableMapOf<Algorithm, Boolean>()
    private val types = mutableMapOf<KeyType, Boolean>()

    /**
     * Tells whether incremental hashing is available, which WebCrypto lacks; without it a digest needs the whole input
     * at once.
     *
     * @since 1.0.0
     */
    public val hasIncrementalDigest: Boolean = backend.hasIncrementalDigest

    /**
     * Tells whether [algorithm] is available.
     *
     * @param algorithm the algorithm.
     * @return true if the platform can run it.
     * @since 1.0.0
     */
    public suspend fun supports(algorithm: Algorithm): Boolean = lock.withLock {
        algorithms.getOrPut(algorithm) { probed(algorithm) }
    }

    /**
     * Tells whether keys of [type] can be generated and used.
     *
     * @param type the key type.
     * @return true if the platform can generate it.
     * @since 1.0.0
     */
    public suspend fun supports(type: KeyType): Boolean = lock.withLock {
        types.getOrPut(type) { probed(type) }
    }

    /**
     * Reports which post-quantum and composite signatures and KEMs the platform runs, and whether it runs the defaults
     * of the crypto policy. Every missing post-quantum algorithm is logged once as a warning, with a hint where the
     * backend knows one, such as a JVM provider without a context for ML-DSA.
     *
     * @return the readiness.
     * @since 2.0.0
     */
    public suspend fun postQuantum(): PostQuantumReadiness {
        val signatures = SignatureAlgorithm.entries.filter { algorithm ->
            algorithm.isPostQuantum && supports(algorithm)
        }
        val kems = KemAlgorithm.entries.filter { algorithm -> algorithm.isPostQuantum && supports(algorithm) }
        val defaults = policy.defaults
        return PostQuantumReadiness(
            signatures = signatures,
            kems = kems,
            isDefaultSignatureAvailable = supports(defaults.signature),
            isDefaultKemAvailable = supports(defaults.kem),
        )
    }

    internal suspend fun hintFor(algorithm: Algorithm): String? = backend.hintFor(algorithm)

    internal suspend fun hintFor(type: KeyType): String? {
        val algorithm = SignatureAlgorithm.entries.firstOrNull { candidate -> candidate.name == type.name }
        return algorithm?.let { found -> backend.hintFor(found) }
    }

    private suspend fun probed(algorithm: Algorithm): Boolean {
        val isSupported = backend.supports(algorithm)
        if (!isSupported) report(algorithm)
        return isSupported
    }

    private suspend fun probed(type: KeyType): Boolean {
        val isSupported = backend.supports(type)
        if (!isSupported) log.unavailable(subject = type.name, isPostQuantum = false, hint = null)
        return isSupported
    }

    private suspend fun report(algorithm: Algorithm) {
        val hint = backend.hintFor(algorithm)
        log.unavailable(subject = algorithm.algorithmName, isPostQuantum = algorithm.isPostQuantum, hint = hint)
    }
}
