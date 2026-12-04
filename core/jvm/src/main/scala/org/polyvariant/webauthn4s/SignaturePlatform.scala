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

import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/** JVM signature verify via JCA.
  *
  * `SHA256withECDSA` hashes `message` internally and consumes the DER ECDSA signature directly, so
  * behaviour matches the Native OpenSSL branch. The ML-DSA providers (JDK 24+ via JEP 497,
  * backported to recent 17 and 21 updates) are looked up by name rather than by any type, so this
  * still compiles for (and runs on) JDKs without them — where the lookup throws
  * `NoSuchAlgorithmException` and ML-DSA fails closed. The per-parameter-set names make JCA reject
  * a key of a different set rather than verify against it. A malformed key/signature surfaces as a
  * `GeneralSecurityException`; we map it to `false` for parity with Native (which returns a
  * Boolean, never throws).
  */
private[webauthn4s] object SignaturePlatform {

  def verify(
    algorithm: SignatureAlgorithm,
    publicKeySpki: Array[Byte],
    message: Array[Byte],
    signature: Array[Byte],
  ): Boolean = {
    val (keyAlgorithm, signatureAlgorithm) = jcaNames(algorithm)
    try {
      val pub = KeyFactory
        .getInstance(keyAlgorithm)
        .generatePublic(new X509EncodedKeySpec(publicKeySpki))
      val sig = Signature.getInstance(signatureAlgorithm)
      sig.initVerify(pub)
      sig.update(message)
      sig.verify(signature)
    } catch {
      case _: GeneralSecurityException => false
    }
  }

  private def jcaNames(algorithm: SignatureAlgorithm): (String, String) =
    algorithm match {
      case SignatureAlgorithm.MlDsa44 => ("ML-DSA-44", "ML-DSA-44")
      case SignatureAlgorithm.MlDsa65 => ("ML-DSA-65", "ML-DSA-65")
      case SignatureAlgorithm.MlDsa87 => ("ML-DSA-87", "ML-DSA-87")
      case SignatureAlgorithm.Es256   => ("EC", "SHA256withECDSA")
    }

}
