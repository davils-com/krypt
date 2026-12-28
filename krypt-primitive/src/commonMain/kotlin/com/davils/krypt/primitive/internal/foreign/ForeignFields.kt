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

package com.davils.krypt.primitive.internal.foreign

import com.davils.kore.core.outcome.getOrNull
import com.davils.krypt.core.encoding.Base64

private const val MAXIMUM_DIGITS: Int = 18
private const val BCRYPT_ALPHABET: String = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
private const val STANDARD_ALPHABET: String = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
private const val INVALID: Char = '!'

internal object ForeignFields {
    fun decimal(text: String): Long? {
        val isCanonical = text.length in 1..MAXIMUM_DIGITS &&
            text.all { char -> char in '0'..'9' } &&
            (text.length == 1 || text[0] != '0')
        return text.takeIf { isCanonical }?.toLong()
    }

    fun decimals(text: String, names: List<String>): List<Long>? {
        val fields = text.split(',')
        val values = fields.zip(names).mapNotNull { (field, name) ->
            field.takeIf { found -> found.startsWith(name) }?.let { found -> decimal(found.substring(name.length)) }
        }
        return values.takeIf { fields.size == names.size && values.size == names.size }
    }

    fun base64(text: String, padding: Boolean): ByteArray? {
        val decoded = Base64.decode(text = text, padding = padding).getOrNull()
        return decoded?.toByteArray()
    }

    fun adaptedBase64(text: String): ByteArray? {
        val isAdapted = '+' !in text
        val standard = text.replace(oldChar = '.', newChar = '+')
        return standard.takeIf { isAdapted }?.let { found -> base64(text = found, padding = false) }
    }

    fun bcryptBase64(text: String): ByteArray? {
        val standard = CharArray(text.length) { index ->
            STANDARD_ALPHABET.getOrElse(BCRYPT_ALPHABET.indexOf(text[index])) { INVALID }
        }
        return base64(text = standard.concatToString(), padding = false)
    }
}
