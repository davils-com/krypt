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

package com.davils.krypt.primitive

import com.davils.krypt.core.algorithm.KemAlgorithm
import com.davils.krypt.core.algorithm.SignatureAlgorithm
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.string.shouldContain

private fun readiness(isSignature: Boolean, isKem: Boolean): PostQuantumReadiness = PostQuantumReadiness(
    signatures = listOf(SignatureAlgorithm.MlDsa87),
    kems = listOf(KemAlgorithm.MlKem1024),
    isDefaultSignatureAvailable = isSignature,
    isDefaultKemAvailable = isKem,
)

class PostQuantumReadinessTest : FunSpec({
    test("a platform is ready only when both defaults run") {
        readiness(isSignature = true, isKem = true).isReady shouldBe true
        readiness(isSignature = true, isKem = false).isReady shouldBe false
        readiness(isSignature = false, isKem = true).isReady shouldBe false
    }

    test("readiness compares, hashes and shows every property") {
        val ready = readiness(isSignature = true, isKem = true)
        ready shouldBe readiness(isSignature = true, isKem = true)
        ready.hashCode() shouldBe readiness(isSignature = true, isKem = true).hashCode()
        ready shouldNotBe readiness(isSignature = true, isKem = false)
        ready.equals("ready") shouldBe false
        ready.toString() shouldContain "ML-DSA-87"
    }
})
