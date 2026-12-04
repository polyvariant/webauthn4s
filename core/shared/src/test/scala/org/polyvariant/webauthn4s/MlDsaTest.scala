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

import org.polyvariant.webauthn4s.MlDsaVectors.*
import org.polyvariant.webauthn4s.SignatureAlgorithm.*
import scodec.bits.ByteVector

/** Cross-platform ML-DSA verify test: the JVM (JCA; JDK 24+ or a backport) and Native (OpenSSL
  * 3.5+) branches must both accept the same OpenSSL-made vectors. On an older JDK or OpenSSL these
  * fail rather than skip — a backend that can't verify ML-DSA rejects every default-configured
  * login.
  */
class MlDsaTest extends munit.FunSuite {

  private def dec(s: String): Array[Byte] = ByteVector.fromValidBase64(s).toArray

  private val cases: List[(SignatureAlgorithm, String, String)] = List(
    (MlDsa44, spki44, sig44),
    (MlDsa65, spki65, sig65),
    (MlDsa87, spki87, sig87),
  )

  cases.foreach { (alg, spki, sig) =>
    test(s"$alg: verifies a valid signature") {
      assert(Signatures.verify(alg, dec(spki), dec(message), dec(sig)))
    }

    test(s"$alg: rejects a tampered signature") {
      val bad = dec(sig)
      bad(0) = (bad(0) ^ 0x01).toByte
      assert(!Signatures.verify(alg, dec(spki), dec(message), bad))
    }

    test(s"$alg: rejects an altered message") {
      val msg = dec(message)
      msg(0) = (msg(0) ^ 0x01).toByte
      assert(!Signatures.verify(alg, dec(spki), msg, dec(sig)))
    }

    test(s"$alg: is identified from its SPKI") {
      assertEquals(SignatureAlgorithm.fromSpki(ByteVector(dec(spki))), Some(alg))
    }

    test(s"$alg: rejects a truncated SPKI") {
      assertEquals(SignatureAlgorithm.fromSpki(ByteVector(dec(spki)).dropRight(1)), None)
    }
  }

  test("a key is only accepted as its own parameter set") {
    for {
      (keyAlg, spki, sig) <- cases
      claimed <- SignatureAlgorithm.values.toList
      if claimed != keyAlg
    } assert(!Signatures.verify(claimed, dec(spki), dec(message), dec(sig)), s"$keyAlg as $claimed")
  }

  test("ES256 is not quantum-safe, the ML-DSA family is") {
    assertEquals(SignatureAlgorithm.quantumSafe, Set(MlDsa44, MlDsa65, MlDsa87))
  }

  test("COSE identifiers") {
    assertEquals(SignatureAlgorithm.values.toList.map(_.coseIdentifier), List(-48, -49, -50, -7))
  }

}
