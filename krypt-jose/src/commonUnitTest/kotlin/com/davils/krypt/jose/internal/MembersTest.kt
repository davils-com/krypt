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

package com.davils.krypt.jose.internal

import com.davils.krypt.jose.JsonValue
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

private const val NUMBER: Long = 7L

private val TEXT: JsonValue = JsonValue.Text("text")
private val INTEGER: JsonValue = JsonValue.Integer(NUMBER)
private val ITEMS: List<JsonValue> = listOf(JsonValue.Text("item"))
private val ARRAY: JsonValue = JsonValue.Array(ITEMS)
private val KINDS: List<JsonValue?> = listOf(
    TEXT,
    INTEGER,
    JsonValue.Bool(false),
    JsonValue.Null,
    ARRAY,
    JsonValue.Object.of(),
    null,
)

class MembersTest : FunSpec({
    test("every reader answers only for its own kind of value") {
        KINDS.forEach { value ->
            value.textOrNull() shouldBe "text".takeIf { value == TEXT }
            value.integerOrNull() shouldBe NUMBER.takeIf { value == INTEGER }
            value.itemsOrNull() shouldBe ITEMS.takeIf { value == ARRAY }
        }
    }
})
