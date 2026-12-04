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

import scodec.bits.ByteVector

/** Verifies a credential signature — the one crypto primitive WebAuthn assertion verify needs.
  *
  * The same API compiles on JVM (JCA) and Scala Native (OpenSSL FFI); the implementation lives in
  * the platform-specific `SignaturePlatform`. ML-DSA needs a JDK with an ML-DSA provider (24+, or a
  * 17/21 update with the backport) and OpenSSL 3.5+ on Native; without one an ML-DSA signature
  * simply fails to verify.
  */
object Signatures {

  /** @param algorithm
    *   the algorithm the key must be. A key of any other shape is rejected up front, so a caller
    *   asking for ML-DSA can never be satisfied by an ECDSA key or vice versa.
    * @param publicKeySpki
    *   DER-encoded SubjectPublicKeyInfo (X.509 SPKI) of the public key.
    * @param message
    *   the signed bytes (for WebAuthn, `authenticatorData ‖ SHA256(clientDataJSON)`). ES256 hashes
    *   them with SHA-256 internally; ML-DSA signs them as they are (pure ML-DSA, empty context).
    * @param signature
    *   for ES256 the ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`, for ML-DSA the raw FIPS 204
    *   signature — in both cases what the authenticator returns, unconverted.
    * @return
    *   true iff the signature is valid for (message, publicKey). Never throws.
    */
  def verify(
    algorithm: SignatureAlgorithm,
    publicKeySpki: Array[Byte],
    message: Array[Byte],
    signature: Array[Byte],
  ): Boolean =
    algorithm.matches(ByteVector(publicKeySpki)) &&
      SignaturePlatform.verify(algorithm, publicKeySpki, message, signature)

}
