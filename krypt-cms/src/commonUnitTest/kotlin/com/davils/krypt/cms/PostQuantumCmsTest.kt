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

package com.davils.krypt.cms

import com.davils.kore.core.outcome.failureOrNull
import com.davils.krypt.asn1.ObjectIdentifier
import com.davils.krypt.cms.enveloped.Credential
import com.davils.krypt.cms.enveloped.Recipient
import com.davils.krypt.cms.enveloped.RecipientType
import com.davils.krypt.cms.fixture.CONTENT
import com.davils.krypt.cms.fixture.Identity
import com.davils.krypt.cms.fixture.Pki
import com.davils.krypt.cms.fixture.cms
import com.davils.krypt.cms.fixture.crypto
import com.davils.krypt.cms.fixture.value
import com.davils.krypt.cms.fixture.verified
import com.davils.krypt.cms.timestamp.TimeStampAuthority
import com.davils.krypt.cms.timestamp.TimeStamps
import com.davils.krypt.core.algorithm.DigestAlgorithm
import com.davils.krypt.core.algorithm.KdfAlgorithm
import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import com.davils.krypt.x509.extension.KeyPurposes
import com.davils.krypt.x509.extension.KeyUsage
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

private const val NAME: String = "post-quantum"

private val POLICY: ObjectIdentifier = ObjectIdentifier.of("1.3.6.1.4.1.99999.20")

private val SIGNERS: Map<KeyType, SignatureAlgorithm> = mapOf(
    KeyType.MlDsa87 to SignatureAlgorithm.MlDsa87,
    KeyType.MlDsa87EcdsaP384 to SignatureAlgorithm.MlDsa87EcdsaP384Sha512,
    KeyType.MlDsa65Ed25519 to SignatureAlgorithm.MlDsa65Ed25519Sha512,
)

private val KEMS: Map<KeyType, KemAlgorithm> = mapOf(
    KeyType.MlKem1024 to KemAlgorithm.MlKem1024,
    KeyType.MlKem1024P384 to KemAlgorithm.MlKem1024P384,
    KeyType.MlKem768X25519 to KemAlgorithm.MlKem768X25519,
)

private suspend fun Pki.encipherment(type: KeyType): Identity =
    issue(type, NAME) { keyUsage(setOf(KeyUsage.KeyEncipherment)) }

class PostQuantumCmsTest : FunSpec({
    test("ML-DSA and composite ML-DSA sign SignedData over SHA-512 where the platform has them") {
        val pki = Pki.create()
        val supported = SIGNERS.filterValues { algorithm -> crypto.capabilities.supports(algorithm) }
        supported.forEach { (type, algorithm) ->
            val identity = pki.issue(type, NAME)
            val signed = cms.sign(CONTENT) { signer(identity.signer, identity.certificate) }
            val signer = signed.signers.single()
            signer.signatureAlgorithm shouldBe algorithm
            signer.digestAlgorithm shouldBe DigestAlgorithm.Sha512
            cms.verified(signed, parameters = pki.parameters).single().certificate shouldBe identity.certificate
            val decoded = cms.decodeSigned(signed.encoded).value()
            cms.verified(decoded, parameters = pki.parameters).single().certificate shouldBe identity.certificate
        }
    }

    test("ML-KEM and composite ML-KEM recipients decrypt with their own key only") {
        val pki = Pki.create()
        val supported = KEMS.filterValues { algorithm -> crypto.capabilities.supports(algorithm) }
        val identities = supported.keys.map { type -> pki.encipherment(type) }
        val recipients = identities.map { identity -> Recipient.Kem(identity.certificate) }
        recipients.forEach { recipient -> recipient.kdf shouldBe KdfAlgorithm.HkdfSha384 }
        if (identities.size == supported.size && identities.isNotEmpty()) {
            val enveloped = cms.envelop(content = CONTENT, recipients = recipients)
            val decoded = cms.decodeEnveloped(enveloped.encoded).value()
            decoded.recipients.map { info -> info.type }.toSet() shouldBe setOf(RecipientType.Kem)
            identities.forEach { identity -> cms.decrypt(decoded, identity.credential).value() shouldBe CONTENT }
        }
        if (identities.size > 1) {
            val swapped = Credential.Certified(identities.first().certificate, identities.last().pair.privateKey)
            val decoded = cms.envelop(content = CONTENT, recipients = recipients.take(1))
            cms.decrypt(decoded, swapped).failureOrNull() shouldNotBe null
        }
    }

    test("a time-stamping authority with an ML-DSA-87 key grants SHA-384 tokens") {
        val pki = Pki.create()
        val tsa = pki.issue(KeyType.MlDsa87, "tsa") {
            keyUsage(setOf(KeyUsage.DigitalSignature))
            extendedKeyUsage(listOf(KeyPurposes.TimeStamping), critical = true)
        }
        val authority = TimeStampAuthority(
            crypto = crypto,
            signer = tsa.signer,
            certificate = tsa.certificate,
            policy = POLICY,
        )
        val timeStamps = TimeStamps(crypto)
        val request = timeStamps.request(CONTENT)
        request.digest shouldBe DigestAlgorithm.Sha384
        val response = timeStamps.decodeResponse(authority.respond(request)).value()
        val token = timeStamps.verify(response, request, pki.parameters).value()
        val signer = token.signedData.signers.single()
        signer.signatureAlgorithm shouldBe SignatureAlgorithm.MlDsa87
    }
})
