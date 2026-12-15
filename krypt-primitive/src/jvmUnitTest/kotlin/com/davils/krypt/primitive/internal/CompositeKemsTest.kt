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

import com.davils.krypt.core.Environment
import com.davils.krypt.primitive.CryptoException
import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

class CompositeKemsTest : FunSpec({
    val jca: Backend = JcaBackend(Environment.Default)
    val failing = CompositeKems(FailingBackend(jca))

    test("a composite ML-KEM refuses to encapsulate when the platform agrees on nothing") {
        Composite.entries.filterNot { composite -> composite.isSignature }.forEach { composite ->
            val pair = CompositeBackend(jca).generate(composite.type)
            shouldThrow<CryptoException> { failing.encapsulate(composite = composite, publicKey = pair.publicKey) }
        }
    }

    test("a composite ML-KEM opens nothing when either component of the platform fails") {
        Composite.entries.filterNot { composite -> composite.isSignature }.forEach { composite ->
            val pair = CompositeBackend(jca).generate(composite.type)
            val (_, encapsulated) = CompositeKems(jca).encapsulate(composite = composite, publicKey = pair.publicKey)
            failing.decapsulate(
                composite = composite,
                privateKey = pair.privateKey,
                encapsulated = encapsulated,
            ) shouldBe null
        }
    }
})
