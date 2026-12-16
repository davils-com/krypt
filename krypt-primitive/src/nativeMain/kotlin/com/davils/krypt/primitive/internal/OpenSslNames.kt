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

import com.davils.krypt.core.LegacyCryptography
import com.davils.krypt.core.algorithm.AeadAlgorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyAgreementAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.KeyWrapAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.primitive.UnsupportedAlgorithmException

@OptIn(LegacyCryptography::class)
internal object OpenSslNames {
    const val HMAC: String = "HMAC"
    const val PBKDF2: String = "PBKDF2"
    const val RSA: String = "RSA"
    const val EC: String = "EC"
    const val ECDSA: String = "ECDSA"
    const val ECDH: String = "ECDH"
    private const val ED25519: String = "ED25519"
    private const val ED448: String = "ED448"
    private const val X25519: String = "X25519"
    private const val X448: String = "X448"

    private val CBC: Map<Int, String> = mapOf(16 to "AES-128-CBC", 24 to "AES-192-CBC", 32 to "AES-256-CBC")

    fun digest(algorithm: DigestAlgorithm): String = when (algorithm) {
        DigestAlgorithm.Sha256 -> "SHA2-256"
        DigestAlgorithm.Sha384 -> "SHA2-384"
        DigestAlgorithm.Sha512 -> "SHA2-512"
        DigestAlgorithm.Sha3256 -> "SHA3-256"
        DigestAlgorithm.Sha3384 -> "SHA3-384"
        DigestAlgorithm.Sha3512 -> "SHA3-512"
        DigestAlgorithm.Sha1 -> "SHA1"
        DigestAlgorithm.Md5 -> "MD5"
    }

    fun aead(algorithm: AeadAlgorithm): String = when (algorithm) {
        AeadAlgorithm.Aes128Gcm -> "AES-128-GCM"
        AeadAlgorithm.Aes256Gcm -> "AES-256-GCM"
        AeadAlgorithm.Aes192Gcm -> "AES-192-GCM"
        AeadAlgorithm.ChaCha20Poly1305 -> "ChaCha20-Poly1305"
    }

    fun keyWrap(algorithm: KeyWrapAlgorithm): String = when (algorithm) {
        KeyWrapAlgorithm.Aes128Kw -> "AES-128-WRAP"
        KeyWrapAlgorithm.Aes256Kw -> "AES-256-WRAP"
        KeyWrapAlgorithm.Aes192Kw -> "AES-192-WRAP"
    }

    fun cbc(keyBytes: Int): String? = CBC[keyBytes]

    fun keyType(type: KeyType): String = when (type.family) {
        KeyFamily.Ec -> EC
        KeyFamily.Rsa -> RSA
        KeyFamily.MlDsa -> "ML-DSA-${type.bits}"
        KeyFamily.MlKem -> "ML-KEM-${type.bits}"
        KeyFamily.Ed25519 -> ED25519
        KeyFamily.Ed448 -> ED448
        KeyFamily.X25519 -> X25519
        KeyFamily.X448 -> X448
        KeyFamily.CompositeMlDsa -> throw UnsupportedAlgorithmException(type.name)
        KeyFamily.CompositeMlKem -> throw UnsupportedAlgorithmException(type.name)
        KeyFamily.SlhDsa -> SlhDsaSets.algorithmOf(type).algorithmName
    }

    fun signature(algorithm: SignatureAlgorithm): String =
        ECDSA.takeIf { algorithm.family == KeyFamily.Ec } ?: signatureKey(algorithm)

    fun signatureKey(algorithm: SignatureAlgorithm): String = when (algorithm.family) {
        KeyFamily.Ec -> EC
        KeyFamily.Rsa -> RSA
        KeyFamily.MlDsa -> algorithm.algorithmName
        KeyFamily.Ed25519 -> ED25519
        KeyFamily.Ed448 -> ED448
        KeyFamily.X25519 -> algorithm.algorithmName
        KeyFamily.X448 -> algorithm.algorithmName
        KeyFamily.MlKem -> algorithm.algorithmName
        KeyFamily.CompositeMlDsa -> algorithm.algorithmName
        KeyFamily.CompositeMlKem -> algorithm.algorithmName
        KeyFamily.SlhDsa -> algorithm.algorithmName
    }

    fun isPss(algorithm: SignatureAlgorithm): Boolean = algorithm.algorithmName.startsWith("RSASSA-PSS")

    fun exchange(algorithm: KeyAgreementAlgorithm): String = when (algorithm) {
        KeyAgreementAlgorithm.X25519 -> X25519
        KeyAgreementAlgorithm.X448 -> X448
        KeyAgreementAlgorithm.EcdhP256 -> ECDH
        KeyAgreementAlgorithm.EcdhP384 -> ECDH
        KeyAgreementAlgorithm.EcdhP521 -> ECDH
    }

    fun kem(algorithm: KemAlgorithm): String = when (algorithm) {
        KemAlgorithm.MlKem768 -> algorithm.algorithmName
        KemAlgorithm.MlKem1024 -> algorithm.algorithmName
        KemAlgorithm.DhkemX25519 -> X25519
        KemAlgorithm.DhkemP256 -> ECDH
        KemAlgorithm.DhkemP384 -> ECDH
        KemAlgorithm.DhkemP521 -> ECDH
        KemAlgorithm.MlKem768X25519 -> throw UnsupportedAlgorithmException(algorithm.algorithmName)
        KemAlgorithm.MlKem1024P384 -> throw UnsupportedAlgorithmException(algorithm.algorithmName)
    }
}
