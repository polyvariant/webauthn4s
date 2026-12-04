/*
 * Copyright 2026 Polyvariant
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

package org.polyvariant.webauthn4s

/** Verifies an ES256 (ECDSA P-256 + SHA-256) signature. NOT quantum-safe — see
  * [[SignatureAlgorithm]]. Shorthand for `Signatures.verify(SignatureAlgorithm.Es256, …)`.
  */
object Es256 {

  /** @see [[Signatures.verify]] */
  def verifySig(publicKeySpki: Array[Byte], message: Array[Byte], signature: Array[Byte]): Boolean =
    Signatures.verify(SignatureAlgorithm.Es256, publicKeySpki, message, signature)

}
