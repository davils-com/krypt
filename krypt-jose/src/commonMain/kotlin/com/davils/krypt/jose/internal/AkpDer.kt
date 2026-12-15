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

package com.davils.krypt.jose.internal

import com.davils.krypt.asn1.Der
import com.davils.krypt.asn1.Tag
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.jose.jwk.Jwk
import com.davils.krypt.primitive.key.PublicKey
import kotlinx.io.bytestring.ByteString

internal object AkpDer {
    private val SEED: Tag = Tag.context(number = 0, isConstructed = false)

    fun keyOf(key: PublicKey): AkpKey? {
        val algorithm = Der.decodeOrNull(key.encoded) {
            readSequence {
                val found = readSequence { readObjectIdentifier() }
                readBitString()
                found
            }
        }
        return algorithm?.let { found -> AkpKey.of(found) }
    }

    fun keyOf(jwk: Jwk): AkpKey = invariant(AkpKey.of(jwk.algorithm))

    fun privateKey(jwk: Jwk): ByteString {
        val priv = invariant(jwk.secret(JwkNames.PRIV)).reveal { bytes -> ByteString(bytes) }
        if (keyOf(jwk).isComposite) return priv
        return Der.encode { element(tag = SEED, content = priv) }
    }

    fun privateParameters(der: ByteString, seedBytes: Int): List<Pair<String, SecretBytes>> {
        val seed = seedBytes.takeIf { bytes -> bytes > 0 }?.let { bytes -> seedOf(der = der, seedBytes = bytes) }
        val priv = seed ?: der.takeIf { seedBytes == 0 }
        requireNotNull(priv) { "JOSE needs the seed of an ML-DSA key, which this key does not carry" }
        return listOf(JwkNames.PRIV to SecretBytes.copyOf(priv))
    }

    private fun seedOf(der: ByteString, seedBytes: Int): ByteString? {
        val alone = Der.decodeOrNull(der) { readElement(SEED).content }
        val both = Der.decodeOrNull(der) {
            readSequence {
                val seed = readOctetString()
                readOctetString()
                seed
            }
        }
        return (alone ?: both)?.takeIf { seed -> seed.size == seedBytes }
    }
}
