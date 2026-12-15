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

import com.davils.krypt.asn1.ObjectIdentifier
import com.davils.krypt.core.algorithm.Algorithm
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyAgreementAlgorithm
import com.davils.krypt.core.algorithm.KeyFamily
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import kotlinx.io.bytestring.ByteString
import kotlinx.io.bytestring.encodeToByteString

private const val ARC: String = "1.3.6.1.5.5.7.6."

internal enum class Composite(
    val type: KeyType,
    val algorithm: Algorithm,
    val objectIdentifier: ObjectIdentifier,
    val label: ByteString,
    val postQuantum: KeyType,
    val traditional: KeyType,
    val digest: DigestAlgorithm,
) {
    MlDsa44EcdsaP256(
        type = KeyType.MlDsa44EcdsaP256,
        algorithm = SignatureAlgorithm.MlDsa44EcdsaP256Sha256,
        objectIdentifier = ObjectIdentifier.of(ARC + "40"),
        label = "COMPSIG-MLDSA44-ECDSA-P256-SHA256".encodeToByteString(),
        postQuantum = KeyType.MlDsa44,
        traditional = KeyType.P256,
        digest = DigestAlgorithm.Sha256,
    ),

    MlDsa44Ed25519(
        type = KeyType.MlDsa44Ed25519,
        algorithm = SignatureAlgorithm.MlDsa44Ed25519Sha512,
        objectIdentifier = ObjectIdentifier.of(ARC + "39"),
        label = "COMPSIG-MLDSA44-Ed25519-SHA512".encodeToByteString(),
        postQuantum = KeyType.MlDsa44,
        traditional = KeyType.Ed25519,
        digest = DigestAlgorithm.Sha512,
    ),

    MlDsa65EcdsaP256(
        type = KeyType.MlDsa65EcdsaP256,
        algorithm = SignatureAlgorithm.MlDsa65EcdsaP256Sha512,
        objectIdentifier = ObjectIdentifier.of(ARC + "45"),
        label = "COMPSIG-MLDSA65-ECDSA-P256-SHA512".encodeToByteString(),
        postQuantum = KeyType.MlDsa65,
        traditional = KeyType.P256,
        digest = DigestAlgorithm.Sha512,
    ),

    MlDsa65EcdsaP384(
        type = KeyType.MlDsa65EcdsaP384,
        algorithm = SignatureAlgorithm.MlDsa65EcdsaP384Sha512,
        objectIdentifier = ObjectIdentifier.of(ARC + "46"),
        label = "COMPSIG-MLDSA65-ECDSA-P384-SHA512".encodeToByteString(),
        postQuantum = KeyType.MlDsa65,
        traditional = KeyType.P384,
        digest = DigestAlgorithm.Sha512,
    ),

    MlDsa65Ed25519(
        type = KeyType.MlDsa65Ed25519,
        algorithm = SignatureAlgorithm.MlDsa65Ed25519Sha512,
        objectIdentifier = ObjectIdentifier.of(ARC + "48"),
        label = "COMPSIG-MLDSA65-Ed25519-SHA512".encodeToByteString(),
        postQuantum = KeyType.MlDsa65,
        traditional = KeyType.Ed25519,
        digest = DigestAlgorithm.Sha512,
    ),

    MlDsa87EcdsaP384(
        type = KeyType.MlDsa87EcdsaP384,
        algorithm = SignatureAlgorithm.MlDsa87EcdsaP384Sha512,
        objectIdentifier = ObjectIdentifier.of(ARC + "49"),
        label = "COMPSIG-MLDSA87-ECDSA-P384-SHA512".encodeToByteString(),
        postQuantum = KeyType.MlDsa87,
        traditional = KeyType.P384,
        digest = DigestAlgorithm.Sha512,
    ),

    MlKem768X25519(
        type = KeyType.MlKem768X25519,
        algorithm = KemAlgorithm.MlKem768X25519,
        objectIdentifier = ObjectIdentifier.of(ARC + "58"),
        label = "\\.//^\\".encodeToByteString(),
        postQuantum = KeyType.MlKem768,
        traditional = KeyType.X25519,
        digest = DigestAlgorithm.Sha3256,
    ),

    MlKem1024P384(
        type = KeyType.MlKem1024P384,
        algorithm = KemAlgorithm.MlKem1024P384,
        objectIdentifier = ObjectIdentifier.of(ARC + "63"),
        label = "MLKEM1024-P384".encodeToByteString(),
        postQuantum = KeyType.MlKem1024,
        traditional = KeyType.P384,
        digest = DigestAlgorithm.Sha3256,
    ),
    ;

    val isSignature: Boolean get() = type.family == KeyFamily.CompositeMlDsa

    val seedBytes: Int get() = SEEDS.getValue(postQuantum)

    val postQuantumPublicBytes: Int get() = POST_QUANTUM_PUBLIC.getValue(postQuantum)

    val traditionalPublicBytes: Int get() = TRADITIONAL_PUBLIC.getValue(traditional)

    val publicBytes: Int get() = postQuantumPublicBytes + traditionalPublicBytes

    val postQuantumOutputBytes: Int get() = POST_QUANTUM_OUTPUT.getValue(postQuantum)

    val postQuantumObjectIdentifier: ObjectIdentifier get() = POST_QUANTUM_OIDS.getValue(postQuantum)

    val postQuantumSignature: SignatureAlgorithm get() = POST_QUANTUM_SIGNATURES.getValue(postQuantum)

    val postQuantumKem: KemAlgorithm get() = POST_QUANTUM_KEMS.getValue(postQuantum)

    val traditionalSignature: SignatureAlgorithm get() = TRADITIONAL_SIGNATURES.getValue(traditional)

    val traditionalAgreement: KeyAgreementAlgorithm get() = TRADITIONAL_AGREEMENTS.getValue(traditional)

    val components: List<Algorithm>
        get() = listOfNotNull(
            POST_QUANTUM_SIGNATURES[postQuantum] ?: POST_QUANTUM_KEMS[postQuantum],
            TRADITIONAL_SIGNATURES[traditional]?.takeIf { isSignature } ?: TRADITIONAL_AGREEMENTS[traditional],
            digest,
        )

    companion object {
        private val SEEDS: Map<KeyType, Int> = mapOf(
            KeyType.MlDsa44 to 32,
            KeyType.MlDsa65 to 32,
            KeyType.MlDsa87 to 32,
            KeyType.MlKem768 to 64,
            KeyType.MlKem1024 to 64,
        )

        private val POST_QUANTUM_PUBLIC: Map<KeyType, Int> = mapOf(
            KeyType.MlDsa44 to 1_312,
            KeyType.MlDsa65 to 1_952,
            KeyType.MlDsa87 to 2_592,
            KeyType.MlKem768 to 1_184,
            KeyType.MlKem1024 to 1_568,
        )

        private val POST_QUANTUM_OUTPUT: Map<KeyType, Int> = mapOf(
            KeyType.MlDsa44 to 2_420,
            KeyType.MlDsa65 to 3_309,
            KeyType.MlDsa87 to 4_627,
            KeyType.MlKem768 to 1_088,
            KeyType.MlKem1024 to 1_568,
        )

        private val TRADITIONAL_PUBLIC: Map<KeyType, Int> = mapOf(
            KeyType.P256 to 65,
            KeyType.P384 to 97,
            KeyType.Ed25519 to 32,
            KeyType.X25519 to 32,
        )

        private val POST_QUANTUM_OIDS: Map<KeyType, ObjectIdentifier> = mapOf(
            KeyType.MlDsa44 to Oids.ML_DSA_44,
            KeyType.MlDsa65 to Oids.ML_DSA_65,
            KeyType.MlDsa87 to Oids.ML_DSA_87,
            KeyType.MlKem768 to Oids.ML_KEM_768,
            KeyType.MlKem1024 to Oids.ML_KEM_1024,
        )

        private val POST_QUANTUM_SIGNATURES: Map<KeyType, SignatureAlgorithm> = mapOf(
            KeyType.MlDsa44 to SignatureAlgorithm.MlDsa44,
            KeyType.MlDsa65 to SignatureAlgorithm.MlDsa65,
            KeyType.MlDsa87 to SignatureAlgorithm.MlDsa87,
        )

        private val POST_QUANTUM_KEMS: Map<KeyType, KemAlgorithm> = mapOf(
            KeyType.MlKem768 to KemAlgorithm.MlKem768,
            KeyType.MlKem1024 to KemAlgorithm.MlKem1024,
        )

        private val TRADITIONAL_SIGNATURES: Map<KeyType, SignatureAlgorithm> = mapOf(
            KeyType.P256 to SignatureAlgorithm.EcdsaSha256,
            KeyType.P384 to SignatureAlgorithm.EcdsaSha384,
            KeyType.Ed25519 to SignatureAlgorithm.Ed25519,
        )

        private val TRADITIONAL_AGREEMENTS: Map<KeyType, KeyAgreementAlgorithm> = mapOf(
            KeyType.P384 to KeyAgreementAlgorithm.EcdhP384,
            KeyType.X25519 to KeyAgreementAlgorithm.X25519,
        )

        private val BY_TYPE: Map<KeyType, Composite> = entries.associateBy { composite -> composite.type }

        private val BY_ALGORITHM: Map<Algorithm, Composite> = entries.associateBy { composite -> composite.algorithm }

        private val BY_OID: Map<ObjectIdentifier, Composite> =
            entries.associateBy { composite -> composite.objectIdentifier }

        fun of(type: KeyType): Composite? = BY_TYPE[type]

        fun of(algorithm: Algorithm): Composite? = BY_ALGORITHM[algorithm]

        fun of(objectIdentifier: ObjectIdentifier): Composite? = BY_OID[objectIdentifier]

        fun of(info: KeyInfo): Composite? = entries.firstOrNull { composite ->
            val type = composite.type
            type.family == info.family && type.curve == info.curve && type.bits == info.bits
        }
    }
}
