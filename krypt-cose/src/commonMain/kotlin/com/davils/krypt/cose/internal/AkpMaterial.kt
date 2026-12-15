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

package com.davils.krypt.cose.internal

import com.davils.krypt.asn1.BitString
import com.davils.krypt.asn1.Der
import com.davils.krypt.asn1.ObjectIdentifier
import com.davils.krypt.asn1.Tag
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.cose.CoseAlgorithm
import kotlinx.io.bytestring.ByteString

internal object AkpMaterial {
    const val SEED_BYTES: Int = 32

    private val SEED: Tag = Tag.context(number = 0, isConstructed = false)
    private val IDENTIFIERS: Map<CoseAlgorithm, ObjectIdentifier> = mapOf(
        CoseAlgorithm.MlDsa44 to ObjectIdentifier.of("2.16.840.1.101.3.4.3.17"),
        CoseAlgorithm.MlDsa65 to ObjectIdentifier.of("2.16.840.1.101.3.4.3.18"),
        CoseAlgorithm.MlDsa87 to ObjectIdentifier.of("2.16.840.1.101.3.4.3.19"),
    )
    private val PUBLIC_BYTES: Map<CoseAlgorithm, Int> = mapOf(
        CoseAlgorithm.MlDsa44 to 1_312,
        CoseAlgorithm.MlDsa65 to 1_952,
        CoseAlgorithm.MlDsa87 to 2_592,
    )
    private val LEVELS: Map<Int, CoseAlgorithm> = mapOf(
        44 to CoseAlgorithm.MlDsa44,
        65 to CoseAlgorithm.MlDsa65,
        87 to CoseAlgorithm.MlDsa87,
    )

    fun isAkp(algorithm: CoseAlgorithm): Boolean = algorithm in IDENTIFIERS

    fun algorithmOf(bits: Int): CoseAlgorithm = LEVELS.getValue(bits)

    fun publicBytes(algorithm: CoseAlgorithm): Int = PUBLIC_BYTES.getValue(algorithm)

    fun spki(algorithm: CoseAlgorithm, pub: ByteString): ByteString = Der.encode {
        sequence {
            sequence { objectIdentifier(IDENTIFIERS.getValue(algorithm)) }
            bitString(BitString(pub))
        }
    }

    fun pkcs8(algorithm: CoseAlgorithm, seed: ByteString): SecretBytes {
        val encoded = Der.encode {
            sequence {
                integer(0L)
                sequence { objectIdentifier(IDENTIFIERS.getValue(algorithm)) }
                octetString(Der.encode { element(tag = SEED, content = seed) })
            }
        }
        return SecretBytes.copyOf(encoded)
    }

    fun seedOf(inner: ByteString): ByteString? {
        val alone = Der.decodeOrNull(inner) { readElement(SEED).content }
        val both = Der.decodeOrNull(inner) {
            readSequence {
                val seed = readOctetString()
                readOctetString()
                seed
            }
        }
        return (alone ?: both)?.takeIf { seed -> seed.size == SEED_BYTES }
    }
}
