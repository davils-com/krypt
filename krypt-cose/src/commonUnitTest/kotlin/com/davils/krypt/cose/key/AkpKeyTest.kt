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

package com.davils.krypt.cose.key

import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.policy.CryptoPolicy
import com.davils.krypt.cose.CoseAlgorithm
import com.davils.krypt.cose.CoseFailure
import com.davils.krypt.cose.CoseSigner
import com.davils.krypt.cose.cbor.Cbor
import com.davils.krypt.cose.cbor.CborBytes
import com.davils.krypt.cose.cbor.CborInteger
import com.davils.krypt.cose.cbor.CborItem
import com.davils.krypt.cose.cbor.CborMap
import com.davils.krypt.cose.fixture.CONTENT
import com.davils.krypt.cose.fixture.cose
import com.davils.krypt.cose.fixture.coseKeys
import com.davils.krypt.cose.fixture.crypto
import com.davils.krypt.cose.fixture.failure
import com.davils.krypt.cose.fixture.utf8
import com.davils.krypt.cose.fixture.value
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import kotlinx.io.bytestring.ByteString

private const val SEED_BYTES: Int = 32
private const val KTY: Long = 1
private const val ALG: Long = 3
private const val PUB: Long = -1
private const val PRIV: Long = -2
private const val AKP: Long = 7
private const val ES256: Long = -7
private const val ML_DSA_87: Long = -50

private val PAIRS: Map<CoseAlgorithm, KeyType> = mapOf(
    CoseAlgorithm.MlDsa44 to KeyType.MlDsa44,
    CoseAlgorithm.MlDsa65 to KeyType.MlDsa65,
    CoseAlgorithm.MlDsa87 to KeyType.MlDsa87,
)

private val PUBLIC_BYTES: Map<KeyType, Int> =
    mapOf(KeyType.MlDsa44 to 1_312, KeyType.MlDsa65 to 1_952, KeyType.MlDsa87 to 2_592)

private fun pubOf(spki: ByteString, type: KeyType): ByteString = spki.substring(spki.size - PUBLIC_BYTES.getValue(type))

private suspend fun supported(): Map<CoseAlgorithm, KeyType> =
    PAIRS.filterKeys { algorithm -> crypto.capabilities.supports(checkNotNull(algorithm.signature)) }

private fun label(value: Long): CborItem = CborInteger.of(value)

private fun mapOf(vararg entries: Pair<Long, CborItem>): ByteString =
    Cbor.encode(CborMap(entries.map { (key, value) -> label(key) to value }))

class AkpKeyTest : FunSpec({
    test("every ML-DSA key converts to an AKP COSE key and back") {
        supported().forEach { (algorithm, type) ->
            val pair = crypto.keys.generate(type)
            val key = CoseKey.of(pair.privateKey, keyId = utf8("kid"))
            key.type shouldBe CoseKeyType.Akp
            key.algorithm shouldBe algorithm
            val decodedPublic = coseKeys.decode(coseKeys.encode(key)).value()
            decodedPublic.publicKey shouldBe pair.publicKey
            val decodedPrivate = coseKeys.encodePrivate(key).use { encoded ->
                encoded.reveal { bytes -> coseKeys.decode(ByteString(bytes)).value() }
            }
            decodedPrivate.publicKey shouldBe pair.publicKey
            coseKeys.thumbprint(decodedPublic) shouldBe coseKeys.thumbprint(key)
            val pub = pubOf(pair.publicKey.encoded, type)
            val required = mapOf(KTY to label(AKP), ALG to label(algorithm.id), PUB to CborBytes(pub))
            coseKeys.thumbprint(key) shouldBe crypto.digests.digest(required, DigestAlgorithm.Sha256)
        }
    }

    test("ML-DSA signs and verifies a COSE_Sign1 with its own parameter set only") {
        supported().forEach { (algorithm, type) ->
            val pair = crypto.keys.generate(type)
            val signer = CoseSigner(key = CoseKey.of(pair.privateKey), algorithm = algorithm)
            val message = cose.sign1(payload = utf8(CONTENT), signer = signer)
            val decoded = cose.decodeSign1(message.encode()).value()
            val verifier = CoseKey.of(pair.publicKey)
            cose.verify(message = decoded, keys = listOf(verifier), algorithms = setOf(algorithm)).value() shouldBe
                utf8(CONTENT)
            val other = CoseKey.of(crypto.keys.generate(type).publicKey)
            cose.verify(message = decoded, keys = listOf(other), algorithms = setOf(algorithm)).failure() shouldBe
                CoseFailure.InvalidSignature
        }
        val mlDsa44 = crypto.keys.generate(KeyType.MlDsa44)
        shouldThrow<IllegalArgumentException> { CoseKey.of(mlDsa44.publicKey, algorithm = CoseAlgorithm.MlDsa87) }
        shouldThrow<IllegalArgumentException> { CoseKey.of(mlDsa44.publicKey, algorithm = CoseAlgorithm.Esp256) }
        val composite = crypto.keys.generate(KeyType.MlDsa87EcdsaP384)
        shouldThrow<IllegalArgumentException> { CoseKey.of(composite.publicKey) }
    }

    test("hostile AKP keys are refused") {
        val first = supported().entries.take(1)
        first.forEach { (algorithm, type) ->
            val pair = crypto.keys.generate(type)
            val pub = CborBytes(pubOf(pair.publicKey.encoded, type))
            val id = label(algorithm.id)
            coseKeys.decode(mapOf(KTY to label(AKP), PUB to pub)).failure() shouldBe CoseFailure.Malformed
            coseKeys.decode(mapOf(KTY to label(AKP), ALG to id)).failure() shouldBe CoseFailure.Malformed
            coseKeys.decode(mapOf(KTY to label(AKP), ALG to label(ES256), PUB to pub)).failure() shouldBe
                CoseFailure.UnsupportedKey
            coseKeys.decode(mapOf(KTY to label(AKP), ALG to id, PUB to CborBytes(ByteString(1)))).failure() shouldBe
                CoseFailure.Malformed
            val shortSeed = CborBytes(ByteString(ByteArray(SEED_BYTES - 1)))
            coseKeys.decode(mapOf(KTY to label(AKP), ALG to id, PUB to pub, PRIV to shortSeed)).failure() shouldBe
                CoseFailure.Malformed
            val foreignSeed = CborBytes(ByteString(ByteArray(SEED_BYTES) { 1 }))
            coseKeys.decode(mapOf(KTY to label(AKP), ALG to id, PUB to pub, PRIV to foreignSeed)).failure() shouldBe
                CoseFailure.Malformed
            val decoded = coseKeys.decode(mapOf(KTY to label(AKP), ALG to id, PUB to pub)).value()
            decoded.publicKey shouldBe pair.publicKey
        }
    }

    test("the recommended algorithm follows the defaults of the policy") {
        CoseAlgorithm.recommended(CryptoPolicy.Modern) shouldBe CoseAlgorithm.MlDsa87
        CoseAlgorithm.recommended(CryptoPolicy.Cnsa2) shouldBe CoseAlgorithm.MlDsa87
        CoseAlgorithm.recommended(CryptoPolicy.Compatible) shouldBe CoseAlgorithm.Ed25519
        CoseAlgorithm.of(ML_DSA_87) shouldBe CoseAlgorithm.MlDsa87
    }
})
