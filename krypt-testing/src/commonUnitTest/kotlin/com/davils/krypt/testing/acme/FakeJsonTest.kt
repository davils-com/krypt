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

package com.davils.krypt.testing.acme

import com.davils.krypt.jose.JsonValue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

private const val NAME: String = "member"
private const val NUMBER: Long = 7L

private val TEXT: JsonValue = JsonValue.Text("text")
private val INTEGER: JsonValue = JsonValue.Integer(NUMBER)
private val ITEMS: List<JsonValue> = listOf(JsonValue.Text("item"))
private val ARRAY: JsonValue = JsonValue.Array(ITEMS)
private val OBJECT: JsonValue.Object = JsonValue.Object.of("inner" to JsonValue.Null)
private val KINDS: List<JsonValue> = listOf(TEXT, INTEGER, JsonValue.Bool(true), JsonValue.Null, ARRAY, OBJECT)

private fun holding(value: JsonValue): JsonValue.Object = JsonValue.Object.of(NAME to value)

class FakeJsonTest : FunSpec({
    test("every reader answers only for its own kind of value and for a missing member") {
        KINDS.forEach { value ->
            val holder = holding(value)
            holder.textOf(NAME) shouldBe "text".takeIf { value == TEXT }
            holder.longOf(NAME) shouldBe NUMBER.takeIf { value == INTEGER }
            holder.itemsOf(NAME) shouldBe ITEMS.takeIf { value == ARRAY }.orEmpty()
            holder.objectOf(NAME) shouldBe OBJECT.takeIf { value == OBJECT }
            holder.isTrue(NAME) shouldBe (value == JsonValue.Bool(true))
        }
        val missing = JsonValue.Object.of()
        missing.textOf(NAME) shouldBe null
        missing.longOf(NAME) shouldBe null
        missing.itemsOf(NAME) shouldBe emptyList()
        texts(listOf("a", "b")) shouldBe JsonValue.Array(listOf(JsonValue.Text("a"), JsonValue.Text("b")))
    }
})
