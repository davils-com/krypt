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

package com.davils.krypt.keyset

import com.davils.kore.core.outcome.Outcome
import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.keyset.fixture.OTHER_ID
import com.davils.krypt.keyset.fixture.RawEntry
import com.davils.krypt.keyset.fixture.crypto
import com.davils.krypt.keyset.fixture.keysetOf
import com.davils.krypt.keyset.fixture.keysets
import com.davils.krypt.keyset.fixture.utf8
import com.davils.krypt.keyset.kms.LocalKms
import com.davils.krypt.primitive.Verification
import com.davils.krypt.primitive.exchange.HpkeSuite
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.nulls.shouldNotBeNull
import io.kotest.matchers.shouldBe
import kotlinx.io.bytestring.ByteString

private const val MESSAGE: String = "signed and sealed before the migration"
private const val SIGNING: String = "signing"
private const val ED25519: String = "Ed25519"
private const val P256: String = "P256"

private val CLASSICAL_SIGNING: KeyPurpose = KeyPurpose.Signing(KeyType.Ed25519)
private val CLASSICAL_HYBRID: KeyPurpose = KeyPurpose.Hybrid(HpkeSuite.X25519Aes256Gcm)

private suspend fun signingTarget(): KeyPurpose {
    val isPostQuantum = crypto.capabilities.supports(KeyType.MlDsa65)
    return KeyPurpose.Signing(KeyType.MlDsa65.takeIf { isPostQuantum } ?: KeyType.P384)
}

private suspend fun hybridTarget(): HpkeSuite {
    val suite = HpkeSuite.MlKem768Aes256Gcm
    val isPostQuantum = crypto.capabilities.supports(suite.kem)
    return suite.takeIf { isPostQuantum } ?: HpkeSuite.P384Aes256Gcm
}

private suspend fun publicOf(type: KeyType): ByteString? {
    val keyset = keysets.generate(KeyPurpose.Signing(type))
    return keyset.primary.publicKey?.encoded
}

class MigrationTest : FunSpec({
    test("a signing key set migrates, signs with its new key and still verifies what its old keys signed") {
        val classical = keysets.rotate(keysets.generate(CLASSICAL_SIGNING))
        val old = keysets.signer(classical).sign(utf8(MESSAGE))
        val target = signingTarget()
        val migrated = keysets.migrate(classical, target)
        migrated.purpose shouldBe target
        KeyPurpose.Aead().hpkeSuite shouldBe null
        KeyPurpose.Mac().hpkeSuite shouldBe null
        target.hpkeSuite shouldBe null
        migrated.keys.size shouldBe classical.keys.size + 1
        classical.keys.forEach { key -> migrated.purposeOf(migrated.keyOf(key.id)) shouldBe CLASSICAL_SIGNING }
        migrated.purposeOf(migrated.primary) shouldBe target
        val fresh = keysets.signer(migrated).sign(utf8(MESSAGE))
        val verifier = keysets.verifier(keysets.publicKeyset(migrated))
        verifier.verify(data = utf8(MESSAGE), signature = old) shouldBe Verification.Valid
        verifier.verify(data = utf8(MESSAGE), signature = fresh) shouldBe Verification.Valid
        val encoded = keysets.encodePublic(keysets.publicKeyset(migrated))
        keysets.decodePublic(encoded).getOrNull() shouldBe keysets.publicKeyset(migrated)
    }

    test("a hybrid key set migrates, encrypts with its new suite and still decrypts with its old keys") {
        val classical = keysets.generate(CLASSICAL_HYBRID)
        val old = keysets.encrypter(classical).encrypt(utf8(MESSAGE))
        val target = hybridTarget()
        val migrated = keysets.migrate(classical, KeyPurpose.Hybrid(target))
        val encrypter = keysets.encrypter(keysets.publicKeyset(migrated))
        encrypter.suite shouldBe target
        val fresh = encrypter.encrypt(utf8(MESSAGE))
        val decrypter = keysets.decrypter(migrated)
        decrypter.decrypt(old) shouldBe utf8(MESSAGE)
        decrypter.decrypt(fresh) shouldBe utf8(MESSAGE)
        val kms = LocalKms(crypto, crypto.keys.generateSecret())
        val decrypted = keysets.decrypt(keysets.encrypt(migrated, kms), kms)
        val reopened = decrypted.getOrNull().shouldNotBeNull()
        reopened shouldBe migrated
        keysets.decrypter(reopened).decrypt(old) shouldBe utf8(MESSAGE)
    }

    test("a migrated key set migrates again and keeps the purpose of every retired key") {
        val first = keysets.migrate(keysets.generate(CLASSICAL_SIGNING), KeyPurpose.Signing(KeyType.P256))
        val second = keysets.migrate(first, KeyPurpose.Signing(KeyType.P384))
        second.keys.map { key -> second.purposeOf(key) } shouldBe listOf(
            CLASSICAL_SIGNING,
            KeyPurpose.Signing(KeyType.P256),
            KeyPurpose.Signing(KeyType.P384),
        )
    }

    test("only a private signing or hybrid key set migrates, and only to another purpose of its kind") {
        val signing = keysets.generate(CLASSICAL_SIGNING)
        shouldThrow<IllegalArgumentException> { keysets.migrate(signing, CLASSICAL_SIGNING) }
        shouldThrow<IllegalArgumentException> { keysets.migrate(signing, CLASSICAL_HYBRID) }
        shouldThrow<IllegalArgumentException> { keysets.migrate(keysets.publicKeyset(signing), signingTarget()) }
        val aead = keysets.generate(KeyPurpose.Aead())
        shouldThrow<IllegalArgumentException> { keysets.migrate(aead, KeyPurpose.Aead()) }
        val full = Keysets(crypto, KeysetLimits(maximumKeys = 1))
        shouldThrow<IllegalArgumentException> { full.migrate(full.generate(CLASSICAL_SIGNING), signingTarget()) }
    }

    test("hostile retired keys are refused") {
        val public = publicOf(KeyType.Ed25519)
        val p256 = publicOf(KeyType.P256)
        val retired = RawEntry(id = OTHER_ID, publicKey = p256, retired = listOf(SIGNING, P256))
        val primary = RawEntry(publicKey = public)
        val valid = keysetOf(listOf(SIGNING, ED25519), listOf(primary, retired), version = 2L)
        val outcome = keysets.decodePublic(valid)
        val decoded = outcome.getOrNull().shouldNotBeNull()
        decoded.purposeOf(decoded.keyOf(KeyId.of(OTHER_ID))) shouldBe KeyPurpose.Signing(KeyType.P256)
        val cases = mapOf(
            keysetOf(listOf(SIGNING, ED25519), listOf(primary, retired)) to KeysetFailure.Malformed,
            keysetOf(
                listOf(SIGNING, P256),
                listOf(RawEntry(publicKey = p256, retired = listOf(SIGNING, P256))),
                version = 2L,
            ) to KeysetFailure.Malformed,
            keysetOf(
                listOf(SIGNING, ED25519),
                listOf(primary, RawEntry(id = OTHER_ID, publicKey = public, retired = listOf(SIGNING, ED25519))),
                version = 2L,
            ) to KeysetFailure.Malformed,
            keysetOf(
                listOf(SIGNING, ED25519),
                listOf(primary, RawEntry(id = OTHER_ID, publicKey = p256, retired = listOf("mac", "HmacSha256"))),
                version = 2L,
            ) to KeysetFailure.Malformed,
            keysetOf(
                listOf(SIGNING, ED25519),
                listOf(primary, RawEntry(id = OTHER_ID, publicKey = p256, retired = listOf(SIGNING, "Ed99"))),
                version = 2L,
            ) to KeysetFailure.Unsupported,
            keysetOf(
                listOf(SIGNING, ED25519),
                listOf(primary, RawEntry(id = OTHER_ID, publicKey = public, retired = listOf(SIGNING, P256))),
                version = 2L,
            ) to KeysetFailure.Malformed,
        )
        cases.forEach { (encoded, failure) -> keysets.decodePublic(encoded) shouldBe Outcome.Failure(failure) }
    }
})
