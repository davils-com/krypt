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

internal enum class ForeignScheme(vararg val identifiers: String) {
    Bcrypt($$"$2a", $$"$2b", $$"$2y"),
    Scrypt($$"$scrypt"),
    Argon2($$"$argon2d", $$"$argon2i", $$"$argon2id"),
    Pbkdf2($$"$pbkdf2", $$"$pbkdf2-sha1", $$"$pbkdf2-sha256", $$"$pbkdf2-sha512"),
    Django("pbkdf2_sha1", "pbkdf2_sha256"),
    ;

    companion object {
        fun of(identifier: String): ForeignScheme? = entries.firstOrNull { scheme -> identifier in scheme.identifiers }
    }
}
