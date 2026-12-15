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

import com.davils.krypt.primitive.internal.openssl.ERR_clear_error
import com.davils.krypt.primitive.internal.openssl.ERR_get_error
import com.davils.krypt.primitive.internal.openssl.OPENSSL_cleanse
import kotlinx.cinterop.CPointed
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.Pinned
import kotlinx.cinterop.UByteVar
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value

private const val HEX: Int = 16

internal fun refuse(operation: String): Nothing {
    val code = ERR_get_error().toString(radix = HEX)
    ERR_clear_error()
    throw OpenSslRefusal(operation = operation, code = code)
}

internal fun succeeded(result: Int, operation: String) {
    if (result <= 0) refuse(operation)
}

internal fun <T : CPointed> CPointer<T>?.orRefuse(operation: String): CPointer<T> = this ?: refuse(operation)

internal inline fun <R> refusing(block: () -> R): R? = try {
    block()
} catch (_: OpenSslRefusal) {
    null
}

internal inline fun <T : CPointed, R> CPointer<T>.freeing(free: (CPointer<T>) -> Unit, block: (CPointer<T>) -> R): R =
    try {
        block(this)
    } finally {
        free(this)
    }

internal inline fun <R> ByteArray.pinnedBytes(block: (CPointer<UByteVar>) -> R): R {
    val target = takeUnless { bytes -> bytes.isEmpty() } ?: ByteArray(1)
    return target.usePinned { pinned -> block(pinned.at(0)) }
}

internal inline fun <R> ByteArray?.pinnedOrNull(block: (CPointer<UByteVar>?) -> R): R {
    if (this == null) return block(null)
    return pinnedBytes(block)
}

internal inline fun measured(operation: String, call: (CPointer<UByteVar>?, CPointer<ULongVar>) -> Int): ByteArray =
    memScoped {
        val length = alloc<ULongVar>()
        length.value = 0u
        succeeded(call(null, length.ptr), operation)
        val output = ByteArray(length.value.toInt())
        output.pinnedBytes { bytes -> succeeded(call(bytes, length.ptr), operation) }
        val result = output.copyOf(length.value.toInt())
        output.cleanse()
        result
    }

internal fun Pinned<ByteArray>.at(index: Int): CPointer<UByteVar> = addressOf(index).reinterpret()

internal fun ByteArray.cleanse() {
    pinnedBytes { bytes -> OPENSSL_cleanse(bytes, length) }
}

internal val ByteArray.length: ULong
    get() = size.toULong()
