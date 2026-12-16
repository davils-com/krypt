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

import com.davils.krypt.asn1.BitString
import com.davils.krypt.asn1.ObjectIdentifier
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import kotlinx.io.bytestring.ByteString

private const val SIGNATURE_ARCS: String = "2.16.840.1.101.3.4.3."
private const val SECURITY_BITS_PER_PUBLIC_BYTE: Int = 4

internal object SlhDsaSets {
    val TYPES: List<KeyType> = KeyType.entries.filter { type -> type.family == KeyFamily.SlhDsa }

    val OIDS: Map<ObjectIdentifier, KeyType> = TYPES.associateBy { type -> objectIdentifierOf(type) }

    fun objectIdentifierOf(type: KeyType): ObjectIdentifier = ObjectIdentifier.of(SIGNATURE_ARCS + type.bits)

    fun typeOf(bits: Int): KeyType? = TYPES.firstOrNull { type -> type.bits == bits }

    fun algorithmOf(type: KeyType): SignatureAlgorithm = SignatureAlgorithm.valueOf(type.name)

    fun nameOf(type: KeyType): String = algorithmOf(type).algorithmName

    fun isMalformed(oid: ObjectIdentifier, privateKey: ByteString): Boolean {
        val type = OIDS[oid] ?: return false
        return privateKey.size != privateBytesOf(type)
    }

    fun publicOf(oid: ObjectIdentifier, privateKey: ByteString): BitString? {
        val type = OIDS[oid] ?: return null
        val publicBytes = publicBytesOf(type)
        val isSized = privateKey.size == privateBytesOf(type)
        return BitString(privateKey.substring(startIndex = publicBytes)).takeIf { isSized }
    }

    fun privateBytesOf(type: KeyType): Int = publicBytesOf(type) * 2

    fun publicBytesOf(type: KeyType): Int = algorithmOf(type).securityBits / SECURITY_BITS_PER_PUBLIC_BYTE
}
