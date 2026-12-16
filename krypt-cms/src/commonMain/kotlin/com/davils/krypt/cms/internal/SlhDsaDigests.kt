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

package com.davils.krypt.cms.internal

import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.SignatureAlgorithm

private const val BITS_PER_BYTE: Int = 8
private const val STRENGTH_FACTOR: Int = 2

internal object SlhDsaDigests {
    private val SHA256_SIGNED: Set<SignatureAlgorithm> = setOf(
        SignatureAlgorithm.SlhDsaSha2Small128,
        SignatureAlgorithm.SlhDsaSha2Fast128,
    )

    fun of(algorithm: SignatureAlgorithm): DigestAlgorithm? {
        val isSlhDsa = algorithm.family == KeyFamily.SlhDsa
        val isSha256 = algorithm in SHA256_SIGNED
        return DigestAlgorithm.Sha256.takeIf { isSha256 } ?: DigestAlgorithm.Sha512.takeIf { isSlhDsa }
    }

    fun isStrongEnough(algorithm: SignatureAlgorithm, digest: DigestAlgorithm?, isAttributed: Boolean): Boolean {
        val isBound = algorithm.family == KeyFamily.SlhDsa && isAttributed
        val bits = digest?.let { found -> found.outputBytes * BITS_PER_BYTE } ?: 0
        return !isBound || bits >= algorithm.securityBits * STRENGTH_FACTOR
    }
}
