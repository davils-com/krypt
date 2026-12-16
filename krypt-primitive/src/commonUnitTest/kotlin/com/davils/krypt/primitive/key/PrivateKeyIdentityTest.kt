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

package com.davils.krypt.primitive.key

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.core.algorithm.KeyType
import com.davils.krypt.primitive.Crypto
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe
import io.kotest.matchers.types.shouldBeSameInstanceAs

class PrivateKeyIdentityTest : FunSpec({
    test("two private keys read from the same encoding are not equal, and a key is only equal to itself") {
        val crypto = Crypto()
        val generated = crypto.keys.generate(KeyType.Ed25519).privateKey
        val encoded = crypto.keys.encodePrivate(generated)
        val first = crypto.keys.decodePrivate(encoded).getOrNull()
        val second = crypto.keys.decodePrivate(encoded).getOrNull()
        encoded.destroy()
        first shouldNotBe null
        first shouldNotBe second
        first shouldBe first
        first.shouldBeSameInstanceAs(first)
        first.hashCode() shouldBe first.hashCode()
    }
})
