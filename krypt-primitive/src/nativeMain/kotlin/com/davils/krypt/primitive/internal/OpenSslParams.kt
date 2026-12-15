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

@file:OptIn(ExperimentalForeignApi::class)

package com.davils.krypt.primitive.internal

import com.davils.krypt.primitive.internal.openssl.OSSL_PARAM
import com.davils.krypt.primitive.internal.openssl.OSSL_PARAM_construct_end
import com.davils.krypt.primitive.internal.openssl.OSSL_PARAM_construct_int
import com.davils.krypt.primitive.internal.openssl.OSSL_PARAM_construct_octet_string
import com.davils.krypt.primitive.internal.openssl.OSSL_PARAM_construct_size_t
import com.davils.krypt.primitive.internal.openssl.OSSL_PARAM_construct_uint64
import com.davils.krypt.primitive.internal.openssl.OSSL_PARAM_construct_utf8_string
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.CValue
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.IntVar
import kotlinx.cinterop.MemScope
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.cstr
import kotlinx.cinterop.get
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value

internal class OpenSslParams(private val scope: MemScope) {
    private val values: MutableList<CValue<OSSL_PARAM>> = mutableListOf()

    fun text(key: String, value: String) {
        val name = key.cstr.getPointer(scope)
        val content = value.cstr.getPointer(scope)
        values += OSSL_PARAM_construct_utf8_string(key = name, buf = content, bsize = 0u)
    }

    fun bytes(key: String, value: CPointer<UByteVar>, length: Int) {
        val name = key.cstr.getPointer(scope)
        values += OSSL_PARAM_construct_octet_string(key = name, buf = value, bsize = length.toULong())
    }

    fun size(key: String, value: Int) {
        val name = key.cstr.getPointer(scope)
        val slot = scope.alloc<ULongVar>()
        slot.value = value.toULong()
        values += OSSL_PARAM_construct_size_t(key = name, buf = slot.ptr)
    }

    fun unsigned(key: String, value: Int) {
        val name = key.cstr.getPointer(scope)
        val slot = scope.alloc<ULongVar>()
        slot.value = value.toULong()
        values += OSSL_PARAM_construct_uint64(key = name, buf = slot.ptr)
    }

    fun integer(key: String, value: Int) {
        val name = key.cstr.getPointer(scope)
        val slot = scope.alloc<IntVar>()
        slot.value = value
        values += OSSL_PARAM_construct_int(key = name, buf = slot.ptr)
    }

    fun build(): CPointer<OSSL_PARAM> {
        val array = scope.allocArray<OSSL_PARAM>(values.size + 1)
        values.forEachIndexed { index, value ->
            val _ = value.place(array[index].ptr)
        }
        val end = OSSL_PARAM_construct_end()
        val _ = end.place(array[values.size].ptr)
        return array
    }
}
