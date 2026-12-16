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

@file:OptIn(DavilsInternal::class)

package com.davils.krypt.jose.jwk

import com.davils.kore.core.annotation.DavilsInternal
import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.core.encoding.Hex
import com.davils.krypt.jose.JoseFailure
import com.davils.krypt.jose.JoseKey
import com.davils.krypt.jose.JsonValue
import com.davils.krypt.jose.fixture.crypto
import com.davils.krypt.jose.fixture.failure
import com.davils.krypt.jose.fixture.keys
import com.davils.krypt.jose.fixture.utf8
import com.davils.krypt.jose.fixture.value
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import io.kotest.matchers.types.shouldBeInstanceOf
import kotlinx.io.bytestring.ByteString

private const val SLH_DSA_SPKI: String = "3030300b0609608648016503040315032100"
private const val SLH_DSA_PUBLIC_BYTES: Int = 32

private const val SEED_BYTES: Int = 32

private val NAMES: Map<KeyType, String> = mapOf(
    KeyType.MlDsa44 to "ML-DSA-44",
    KeyType.MlDsa65 to "ML-DSA-65",
    KeyType.MlDsa87 to "ML-DSA-87",
    KeyType.MlDsa44EcdsaP256 to "ML-DSA-44-ES256",
    KeyType.MlDsa65EcdsaP256 to "ML-DSA-65-ES256",
    KeyType.MlDsa65EcdsaP384 to "ML-DSA-65-ES384",
    KeyType.MlDsa87EcdsaP384 to "ML-DSA-87-ES384",
    KeyType.MlDsa44Ed25519 to "ML-DSA-44-Ed25519",
)

private val COMPONENTS: Map<KeyType, SignatureAlgorithm> = mapOf(
    KeyType.MlDsa44 to SignatureAlgorithm.MlDsa44,
    KeyType.MlDsa65 to SignatureAlgorithm.MlDsa65,
    KeyType.MlDsa87 to SignatureAlgorithm.MlDsa87,
    KeyType.MlDsa44EcdsaP256 to SignatureAlgorithm.MlDsa44,
    KeyType.MlDsa65EcdsaP256 to SignatureAlgorithm.MlDsa65,
    KeyType.MlDsa65EcdsaP384 to SignatureAlgorithm.MlDsa65,
    KeyType.MlDsa87EcdsaP384 to SignatureAlgorithm.MlDsa87,
    KeyType.MlDsa44Ed25519 to SignatureAlgorithm.MlDsa44,
)

private suspend fun supported(): List<KeyType> =
    NAMES.keys.filter { type -> crypto.capabilities.supports(COMPONENTS.getValue(type)) }

private fun objectOf(jwk: Jwk): JsonValue.Object = keys.parse(jwk.encode()).value()

private fun changed(jwk: Jwk, name: String, value: JsonValue?): String {
    val members = objectOf(jwk).members.filter { (found, _) -> found != name }
    val replaced = members + listOfNotNull(value?.let { found -> name to found })
    return JsonValue.Object(replaced).encode()
}

private fun slhDsaPublicKey(): ByteString {
    val decoded = Hex.decode(SLH_DSA_SPKI + "00".repeat(SLH_DSA_PUBLIC_BYTES))
    return checkNotNull(decoded.getOrNull())
}

class AkpTest : FunSpec({
    test("every ML-DSA and composite key of JOSE converts to an AKP JWK and back") {
        supported().forEach { type ->
            val pair = crypto.keys.generate(type)
            val publicJwk = keys.of(pair.publicKey, keyId = type.name)
            publicJwk.type shouldBe JwkType.Akp
            publicJwk.curve shouldBe null
            publicJwk.algorithm shouldBe NAMES.getValue(type)
            val decodedPublic = keys.decode(publicJwk.encode()).value()
            decodedPublic shouldBe publicJwk
            keys.publicKey(decodedPublic).value() shouldBe pair.publicKey
            val privateJwk = keys.of(pair.privateKey, keyId = type.name)
            val priv = checkNotNull(privateJwk.secret("priv"))
            val isComposite = type.name.length > NAMES.getValue(KeyType.MlDsa87).length
            (priv.size == SEED_BYTES) shouldBe !isComposite
            val decodedPrivate = keys.decode(privateJwk.encode()).value()
            val privateKey = keys.privateKey(decodedPrivate).value()
            privateKey.publicKey shouldBe pair.publicKey
            keys.of(privateKey).encode() shouldBe keys.of(pair.privateKey).encode()
            val converted = keys.key(decodedPrivate).value()
            converted.shouldBeInstanceOf<JoseKey.Private>()
            keys.thumbprint(decodedPublic) shouldBe keys.thumbprint(decodedPrivate)
        }
    }

    test("the thumbprint of an AKP key covers alg, kty and pub of RFC 9964") {
        val first = supported().take(1)
        first.forEach { type ->
            val jwk = keys.of(crypto.keys.generate(type).publicKey)
            val pub = checkNotNull(objectOf(jwk)["pub"])
            val required = JsonValue.Object(
                listOf("alg" to JsonValue.Text(NAMES.getValue(type)), "kty" to JsonValue.Text("AKP"), "pub" to pub),
            )
            keys.thumbprint(jwk) shouldBe crypto.digests.digest(utf8(required.encode()), DigestAlgorithm.Sha256)
        }
    }

    test("an AKP key names its algorithm and never another") {
        val first = supported().take(1)
        first.forEach { type ->
            val pair = crypto.keys.generate(type)
            shouldThrow<IllegalArgumentException> { keys.of(pair.publicKey, algorithm = "ES256") }
            keys.of(pair.publicKey, algorithm = NAMES.getValue(type)).algorithm shouldBe NAMES.getValue(type)
        }
        val unnamed = crypto.keys.generate(KeyType.MlDsa65Ed25519)
        shouldThrow<IllegalArgumentException> { keys.of(unnamed.publicKey) }
        val kem = crypto.keys.generate(KeyType.MlKem768)
        shouldThrow<IllegalArgumentException> { keys.of(kem.publicKey) }
        val hashBased = crypto.keys.decodePublic(slhDsaPublicKey()).getOrNull()
        shouldThrow<IllegalArgumentException> { keys.of(hashBased.shouldNotBeNull()) }
    }

    test("hostile AKP keys are refused") {
        val first = supported().take(1)
        first.forEach { type ->
            val pair = crypto.keys.generate(type)
            val jwk = keys.of(pair.privateKey)
            val name = NAMES.getValue(type)
            keys.decode(changed(jwk, "alg", null)).failure() shouldBe JoseFailure.UnsupportedAlgorithm
            keys.decode(changed(jwk, "alg", JsonValue.Text("ML-DSA-65-Ed25519"))).failure() shouldBe
                JoseFailure.UnsupportedAlgorithm
            keys.decode(changed(jwk, "crv", JsonValue.Text("P-256"))).failure() shouldBe JoseFailure.Malformed
            keys.decode(changed(jwk, "pub", JsonValue.Text("AAAA"))).failure() shouldBe JoseFailure.Malformed
            keys.decode(changed(jwk, "priv", JsonValue.Text("AAAA"))).failure() shouldBe JoseFailure.Malformed
            keys.decode(changed(jwk, "x", JsonValue.Text("AAAA"))).failure() shouldBe JoseFailure.Malformed
            val other = keys.of(crypto.keys.generate(type).privateKey)
            val foreignPriv = checkNotNull(objectOf(other)["priv"])
            val mixed = keys.decode(changed(jwk, "priv", foreignPriv)).value()
            keys.privateKey(mixed).failure() shouldBe JoseFailure.InvalidKey
            keys.decode(changed(jwk, "alg", JsonValue.Text(name))).value() shouldBe jwk
        }
    }
})
