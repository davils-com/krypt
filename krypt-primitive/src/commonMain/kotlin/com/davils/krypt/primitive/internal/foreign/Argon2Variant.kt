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

internal enum class Argon2Variant(val type: Int) {
    DataDependent(type = 0),
    DataIndependent(type = 1),
    Hybrid(type = 2),
    ;

    fun isIndependent(pass: Int, slice: Int): Boolean = when (this) {
        DataDependent -> false
        DataIndependent -> true
        Hybrid -> pass == 0 && slice < 2
    }
}
