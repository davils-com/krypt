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

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.asn1.BitString
import com.davils.krypt.asn1.Der
import com.davils.krypt.asn1.ObjectIdentifier
import com.davils.krypt.asn1.Tag
import com.davils.krypt.asn1.readRemaining
import com.davils.krypt.core.SecretBytes
import com.davils.krypt.core.algorithm.EllipticCurve
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.primitive.UnsupportedAlgorithmException
import com.davils.krypt.primitive.key.KeyPair
import com.davils.krypt.primitive.key.PrivateKey
import com.davils.krypt.primitive.key.PublicKey
import kotlinx.io.bytestring.ByteString

private const val EC_VERSION: Int = 1
private const val CURVE_PRIVATE_BYTES: Int = 32
private const val COMPOSITE_VERSION: Long = 1L

internal object CompositeKeys {
    private val PUBLIC_KEY: Tag = Tag.context(number = 1, isConstructed = false)

    private val CURVE_KEYS: Map<KeyType, ObjectIdentifier> = mapOf(
        KeyType.Ed25519 to Oids.ED25519,
        KeyType.X25519 to Oids.X25519,
    )

    fun publicComponentsOf(composite: Composite, key: PublicKey): Pair<PublicKey, PublicKey>? {
        val raw = key.raw
        if (raw.size != composite.publicBytes) return null
        val split = composite.postQuantumPublicBytes
        val postQuantum = publicOf(type = composite.postQuantum, raw = raw.substring(startIndex = 0, endIndex = split))
        val traditional = traditionalPublicOf(composite = composite, raw = raw.substring(startIndex = split))
        return pairOf(first = postQuantum, second = traditional)
    }

    fun traditionalPublicOf(composite: Composite, raw: ByteString): PublicKey? {
        val isSized = raw.size == composite.traditionalPublicBytes
        return publicOf(type = composite.traditional, raw = raw).takeIf { isSized }
    }

    fun privateComponentsOf(composite: Composite, key: PrivateKey): Pair<PrivateKey, PrivateKey> {
        val encoding = checkNotNull(key.encodingOrNull()) { "A composite private key needs its encoding" }
        val parts = encoding.reveal { bytes -> privateOctetsOf(ByteString(bytes)) }
        val components = parts?.let { octets -> componentsOf(composite, octets) }
        return checkNotNull(components) { "The composite private key is malformed" }
    }

    fun isWellFormed(composite: Composite, privateOctets: ByteString): Boolean {
        val isSized = privateOctets.size > composite.seedBytes
        val traditional = privateOctets.substring(composite.seedBytes.coerceAtMost(privateOctets.size))
        return isSized && traditionalSecretOf(composite.traditional, traditional) != null
    }

    fun compose(composite: Composite, postQuantum: KeyPair, traditional: KeyPair): KeyPair {
        val seed = postQuantum.privateKey.encodingOrNull()?.reveal { bytes -> seedOf(composite, ByteString(bytes)) }
        val secret = traditional.privateKey.encodingOrNull()?.reveal { bytes ->
            privateOctetsOf(ByteString(bytes))?.let { octets -> canonicalTraditionalOf(composite.traditional, octets) }
        }
        if (seed == null || secret == null) throw UnsupportedAlgorithmException(composite.type.name)
        val raw = ByteString(postQuantum.publicKey.raw.toByteArray() + traditional.publicKey.raw.toByteArray())
        val algorithm = Der.encode { sequence { objectIdentifier(composite.objectIdentifier) } }
        val spki = KeyCodec.spkiOf(algorithm = algorithm, publicBits = BitString(raw))
        val publicKey = checkNotNull(PublicKey.decode(spki).getOrNull())
        val pkcs8 = Der.encode {
            sequence {
                integer(COMPOSITE_VERSION)
                raw(algorithm)
                octetString(ByteString(seed.toByteArray() + secret.toByteArray()))
                element(tag = PUBLIC_KEY, content = ByteString(byteArrayOf(0) + raw.toByteArray()))
            }
        }
        val privateKey = SecretBytes.adopt(pkcs8.toByteArray()).use { encoded ->
            checkNotNull(PrivateKey.decode(encoded).getOrNull())
        }
        return KeyPair(publicKey = publicKey, privateKey = privateKey.withPublic(publicKey))
    }

    private fun componentsOf(composite: Composite, octets: ByteString): Pair<PrivateKey, PrivateKey>? {
        if (!isWellFormed(composite, octets)) return null
        val seed = octets.substring(startIndex = 0, endIndex = composite.seedBytes)
        val traditional = octets.substring(composite.seedBytes)
        val postQuantumKey = privateOf(
            algorithm = algorithmOf(composite.postQuantum),
            privateKey = Der.encode { element(tag = Tag.context(number = 0, isConstructed = false), content = seed) },
        )
        val traditionalKey = privateOf(
            algorithm = algorithmOf(composite.traditional),
            privateKey = traditional.takeIf { composite.traditional.family == KeyFamily.Ec }
                ?: Der.encode { octetString(traditional) },
        )
        return pairOf(first = postQuantumKey, second = traditionalKey)
    }

    private fun <T> pairOf(first: T?, second: T?): Pair<T, T>? {
        if (first == null || second == null) return null
        return first to second
    }

    private fun privateOf(algorithm: ByteString, privateKey: ByteString): PrivateKey? {
        val encoded = KeyCodec.pkcs8Of(algorithm = algorithm, privateKey = privateKey)
        return SecretBytes.adopt(encoded.toByteArray()).use { secret -> PrivateKey.decode(secret).getOrNull() }
    }

    private fun publicOf(type: KeyType, raw: ByteString): PublicKey? {
        val spki = KeyCodec.spkiOf(algorithm = algorithmOf(type), publicBits = BitString(raw))
        return PublicKey.decode(spki).getOrNull()
    }

    private fun algorithmOf(type: KeyType): ByteString {
        val curve = type.curve
        if (curve != null) return KeyCodec.ecAlgorithm(curve)
        return Der.encode { sequence { objectIdentifier(objectIdentifierOf(type)) } }
    }

    private fun objectIdentifierOf(type: KeyType): ObjectIdentifier =
        Composite.entries.firstOrNull { composite -> composite.postQuantum == type }?.postQuantumObjectIdentifier
            ?: CURVE_KEYS.getValue(type)

    private fun privateOctetsOf(pkcs8: ByteString): ByteString? = Der.decodeOrNull(pkcs8) {
        readSequence {
            readInteger()
            readElement(Tag.Sequence)
            val octets = readOctetString()
            val _ = readRemaining()
            octets
        }
    }

    private fun seedOf(composite: Composite, pkcs8: ByteString): ByteString? {
        val octets = privateOctetsOf(pkcs8) ?: return null
        val alone = Der.decodeOrNull(octets) { readElement(Tag.context(number = 0, isConstructed = false)).content }
        val both = Der.decodeOrNull(octets) {
            readSequence {
                val seed = readOctetString()
                readOctetString()
                seed
            }
        }
        return (alone ?: both)?.takeIf { seed -> seed.size == composite.seedBytes }
    }

    private fun canonicalTraditionalOf(type: KeyType, octets: ByteString): ByteString? {
        val curve = type.curve
            ?: return Der.decodeOrNull(octets) { readOctetString() }?.takeIf { raw -> raw.size == CURVE_PRIVATE_BYTES }
        return scalarOf(curve, octets)?.let { scalar -> ecPrivateKeyOf(curve, scalar) }
    }

    private fun traditionalSecretOf(type: KeyType, octets: ByteString): ByteString? {
        val curve = type.curve ?: return octets.takeIf { raw -> raw.size == CURVE_PRIVATE_BYTES }
        return scalarOf(curve, octets)?.let { octets }
    }

    private fun scalarOf(curve: EllipticCurve, ecPrivateKey: ByteString): ByteString? {
        val scalar = Der.decodeOrNull(ecPrivateKey) {
            readSequence {
                readInteger()
                val scalar = readOctetString()
                val named = readOptionalExplicit(0) { readObjectIdentifier() }
                readOptionalExplicit(1) { readBitString() }
                scalar.takeIf { named == null || named == ObjectIdentifier.of(curve.objectIdentifier) }
            }
        }
        return scalar?.let { found -> padded(found, curve.fieldBytes) }
    }

    private fun padded(scalar: ByteString, size: Int): ByteString? {
        if (scalar.size > size) return null
        return ByteString(ByteArray(size - scalar.size) + scalar.toByteArray())
    }

    private fun ecPrivateKeyOf(curve: EllipticCurve, scalar: ByteString): ByteString = Der.encode {
        sequence {
            integer(EC_VERSION.toLong())
            octetString(scalar)
            explicit(0) { objectIdentifier(ObjectIdentifier.of(curve.objectIdentifier)) }
        }
    }
}
