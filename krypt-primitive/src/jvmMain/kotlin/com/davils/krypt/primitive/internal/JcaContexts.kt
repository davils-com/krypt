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

import com.davils.kore.core.failure.rethrowIfFatal
import java.security.Signature
import java.security.spec.AlgorithmParameterSpec

internal object JcaContexts {
    private const val SPECIFICATION: String = "org.bouncycastle.jcajce.spec.ContextParameterSpec"

    fun specificationOf(signature: Signature, context: ByteArray): AlgorithmParameterSpec? {
        val loader = signature.provider.javaClass.classLoader ?: return null
        return try {
            val type = Class.forName(SPECIFICATION, false, loader)
            val created = type.getConstructor(ByteArray::class.java).newInstance(context.copyOf())
            created as? AlgorithmParameterSpec
        } catch (missing: ReflectiveOperationException) {
            missing.rethrowIfFatal()
            null
        }
    }
}
