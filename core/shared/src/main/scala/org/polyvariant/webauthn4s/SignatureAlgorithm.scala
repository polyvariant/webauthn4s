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
import scodec.bits.hex

/** A credential signature algorithm this library can verify, identified by the shape of the
  * credential's public key (its DER SubjectPublicKeyInfo).
  *
  * The ML-DSA variants (FIPS 204) are post-quantum; ES256 is not — a large enough quantum computer
  * recovers a P-256 private key from its public key, and the public key is exactly what a relying
  * party stores and an authenticator hands out at registration. [[SignatureAlgorithm.quantumSafe]]
  * is therefore what [[AssertionVerifier.Expectations]] allows unless told otherwise.
  *
  * @param coseIdentifier
  *   the COSE algorithm identifier — what goes in `pubKeyCredParams[].alg` at registration.
  */
enum SignatureAlgorithm(
  val coseIdentifier: Int,
  private[webauthn4s] val spkiHeader: ByteVector,
  private[webauthn4s] val publicKeyLength: Int,
) {

  /** ML-DSA-44 (NIST security category 2). Pure ML-DSA with an empty context, as COSE specifies. */
  case MlDsa44
    extends SignatureAlgorithm(-48, hex"30820532300b06096086480165030403110382052100", 1312)

  /** ML-DSA-65 (NIST security category 3). */
  case MlDsa65
    extends SignatureAlgorithm(-49, hex"308207b2300b0609608648016503040312038207a100", 1952)

  /** ML-DSA-87 (NIST security category 5). */
  case MlDsa87
    extends SignatureAlgorithm(-50, hex"30820a32300b060960864801650304031303820a2100", 2592)

  /** ECDSA over P-256 with SHA-256, uncompressed point. NOT quantum-safe; allow it explicitly. */
  case Es256
    extends SignatureAlgorithm(-7, hex"3059301306072a8648ce3d020106082a8648ce3d03010703420004", 64)

  /** Every algorithm's SPKI is a fixed DER header (whose length fields already commit to the key
    * size) followed by the raw key, so an exact header + exact length identifies it. Key validity
    * is left to the backend's decoder.
    */
  private[webauthn4s] def matches(spki: ByteVector): Boolean =
    spki.size == spkiHeader.size + publicKeyLength && spki.startsWith(spkiHeader)

}

object SignatureAlgorithm {

  /** The post-quantum algorithms — the default for [[AssertionVerifier.Expectations]]. */
  val quantumSafe: Set[SignatureAlgorithm] = Set(MlDsa44, MlDsa65, MlDsa87)

  /** Identify a public key's algorithm from its DER SubjectPublicKeyInfo, or `None` for a key no
    * algorithm here covers (other curves, compressed points, RSA, Ed25519, …). Matching is strict
    * because the backends are not: JCA accepts any EC curve and OpenSSL any key type it knows, so
    * neither alone enforces that the key is the algorithm it was registered as.
    */
  def fromSpki(spki: ByteVector): Option[SignatureAlgorithm] = values.find(_.matches(spki))

}
