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

plugins {
    `java-platform`
    id("krypt.base")
    id("krypt.dependency-locking")
    id("krypt.git-hooks")
    id("krypt.publish")
}

val jvmSuffix = "-jvm"
val notManaged: Set<String> = setOf(name, "krypt-benchmark")
val jvmOnly: Set<String> = setOf("krypt-tls")
val moduleNames: List<String> = rootProject.subprojects.map { module -> module.name } - notManaged
val jvmArtifacts: List<String> = (moduleNames - jvmOnly).map { module -> module + jvmSuffix }

afterEvaluate {
    jvmArtifacts.forEach { artifact -> dependencies.constraints.add("api", "$group:$artifact:$version") }
}

val bomCheck: TaskProvider<BomCheck> = tasks.register<BomCheck>("kryptBomCheck") {
    val pom = tasks.named<GenerateMavenPom>("generatePomFileForMavenPublication")
    pomFile = layout.file(pom.map { task -> task.destination })
    expected = moduleNames + jvmArtifacts
    dependsOn(pom)
}

tasks.named("check") {
    dependsOn(bomCheck)
}
