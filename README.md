# webauthn4s

A small, cross-platform (JVM + Scala Native) [WebAuthn](https://www.w3.org/TR/webauthn-2/)
**assertion verifier** for Scala 3 — the server side of a passkey login.

Given the fields a browser returns from `navigator.credentials.get()` and the expected
relying-party context, it tells you whether the assertion is valid. It's pure and total:
inputs in, `Either[String, AuthenticatorData]` out, never throws. The only platform-specific piece is the
signature check, which uses JCA on the JVM and OpenSSL (via FFI) on Native.

**Quantum-safe by default.** Out of the box, only post-quantum **ML-DSA** (FIPS 204) credentials
are accepted. ES256 (ECDSA P-256) — what nearly every authenticator produces today — has to be
allowed explicitly; see [Algorithms](#algorithms).

It also ships an **HMAC challenge** helper: tokens are self-validating, so the only server-side
state is a short-lived set of already-used challenges (see [Replay protection](#replay-protection)).

## Scope

- ✅ Assertion (authentication) verification: type, origin, cross-origin flag, challenge match,
  rpId hash, user-present and user-verified flags, signature, signature counter.
- ✅ Signatures: ML-DSA-44, ML-DSA-65, ML-DSA-87 (default), ES256 (opt-in).
- ✅ Challenge issue/validate (HMAC-SHA256, TTL-bounded, single-use via a pluggable `ReplayGuard`).
- ❌ Attestation (registration) verification — out of scope. Registration is expected to
  happen out-of-band: capture the credential's public key (SPKI) once and hand it to this
  library as an expectation (see [Registration](#registration)).
- ❌ Other algorithms (EdDSA, RS256, composite/hybrid ML-DSA + ECDSA).

## Usage

```scala
libraryDependencies += "org.polyvariant" %%% "webauthn4s" % "<version>"
```

```scala
import org.polyvariant.webauthn4s.AssertionVerifier
import org.polyvariant.webauthn4s.AssertionVerifier.{Assertion, Expectations}
import scodec.bits.ByteVector

val expected = Expectations(
  rpId = "example.com",
  origin = "https://example.com",
  publicKeySpki = ByteVector(/* the credential's DER SPKI public key */),
  // allowedAlgorithms = SignatureAlgorithm.quantumSafe  — the default; see "Algorithms"
)

val assertion = Assertion(
  authenticatorData = /* bytes from the browser */,
  clientDataJson    = /* bytes from the browser */,
  signature         = /* bytes from the browser */,
  challenge         = /* the Challenge.Validated returned by challenge.validate(token, now) */,
)

AssertionVerifier.verify(expected, assertion) match {
  case Right(authData) => // authenticated; persist authData.counter as the next `signCount`
  case Left(reason)    => // reject; `reason` names the first failing check
}
```

Challenges. The library is `F[_]`-polymorphic: you build a `Challenge[F]` over a fixed secret
and TTL (with an ambient `SecureRandom[F]` and `ReplayGuard[F]`), then pass it around. You supply the
current time (as a `FiniteDuration` since the epoch) per call, so it stays referentially
transparent.

```scala
import cats.effect.IO
import cats.effect.std.SecureRandom
import org.polyvariant.webauthn4s.Challenge
import org.polyvariant.webauthn4s.ReplayGuard
import scala.concurrent.duration.*

for {
  given SecureRandom[IO] <- SecureRandom.javaSecuritySecureRandom[IO]
  given ReplayGuard[IO]  <- ReplayGuard.inMemory[IO]              // single process only, see below
  challenge              <- Challenge[IO](secret, ttl = 60.seconds) // hold & pass this around
  now                    <- IO.realTime                             // FiniteDuration since epoch
  token                  <- challenge.issue(now)                    // hand `token` to the client
  // ...later, on verify:
  validated              <- challenge.validate(token, now)          // Either[String, Challenge.Validated]
} yield validated
```

`secret` must be at least 32 random bytes (e.g. `openssl rand -base64 32`, loaded from your
secret store); `Challenge.apply` fails with an `IllegalArgumentException` otherwise.

`Assertion.challenge` only accepts a `Challenge.Validated`, so a challenge taken from the
request can't be passed to `verify` by accident. If you issue and consume challenges with your
own server-side store instead, wrap them with `Challenge.Validated.trusted(bytes)`.

### Algorithms

| `SignatureAlgorithm` | COSE `alg` | Quantum-safe | Allowed by default |
| --- | --- | --- | --- |
| `MlDsa44` | -48 | ✅ | ✅ |
| `MlDsa65` | -49 | ✅ | ✅ |
| `MlDsa87` | -50 | ✅ | ✅ |
| `Es256` | -7 | ❌ | ❌ |

The algorithm is read off the stored public key, and `verify` rejects a credential whose
algorithm isn't in `Expectations.allowedAlgorithms` (`"signature algorithm not allowed: Es256"`),
before looking at its signature.

Why ES256 is off by default: an assertion is only as strong as the credential key, and a large
enough quantum computer derives a P-256 private key from its public key — which is not a secret.
Unlike encrypted traffic there's nothing to "harvest now", but every stored ES256 credential
becomes forgeable the day such a machine exists, so migrating takes years of lead time.

**Most authenticators can't make ML-DSA credentials yet.** Until yours can, allow ES256
explicitly — ideally alongside ML-DSA, so credentials can move over as authenticators gain it:

```scala
Expectations(
  rpId = "example.com",
  origin = "https://example.com",
  publicKeySpki = storedKey,
  allowedAlgorithms = SignatureAlgorithm.quantumSafe + SignatureAlgorithm.Es256,
)
```

Runtime requirements for ML-DSA: a JDK with an ML-DSA provider on the JVM — JDK 24+ (JEP 497),
and recent JDK 17 and 21 updates carry a backport (17.0.21 and 21.0.13 do; JDK 11 has none) — and
**OpenSSL 3.5+** on Native. `java.security.Signature.getInstance("ML-DSA-44")` tells you whether
yours has one. Without it the library still runs (it targets JDK 11), but every ML-DSA signature
fails to verify — so with the defaults, every login is rejected. It fails closed, never open.

### Registration

When creating credentials, list only algorithms you allow, preferring ML-DSA, so an authenticator
doesn't pick one `verify` will reject:

```js
navigator.credentials.create({ publicKey: { pubKeyCredParams: [
  { type: "public-key", alg: -49 },  // ML-DSA-65
  { type: "public-key", alg: -48 },  // ML-DSA-44
  { type: "public-key", alg: -7 },   // ES256 — only if you allow it
], ... } })
```

Store the key as a DER SubjectPublicKeyInfo — what `AuthenticatorAttestationResponse.getPublicKey()`
returns (for ES256, with an uncompressed point). Check `getPublicKeyAlgorithm()` to see which one
the authenticator picked. A browser returns `null` from `getPublicKey()` for algorithms it doesn't
know itself, which may include ML-DSA; then build the SPKI from the COSE key in the attestation
object (an ML-DSA SPKI is a fixed 22-byte DER header followed by the raw public key).

### User verification

By default `verify` requires the authenticator's **user-verified (UV)** flag, not just
user-present. UP alone is a touch: anyone holding a security key (or an unlocked phone) passes.
UV means the authenticator checked a PIN, biometric or device unlock. Request it from the
browser too, with `userVerification: "required"` in the `navigator.credentials.get()` options —
the flags are signed, so the server-side check is what actually enforces it.

Physical security keys: FIDO2 keys verify users via a PIN (or a fingerprint on biometric
models); a key without a PIN set will usually make the browser prompt to create one. Legacy
U2F-only keys can't verify users at all — if you must accept them, or this login is a second
factor, set `requireUserVerification = false`.

### Signature counter

Pass the credential's stored counter as `Expectations.signCount`, and store
`authData.counter` after each successful `verify`. If either value is nonzero, the new counter
must be strictly greater, otherwise `verify` rejects with a possible-clone error. Hardware
security keys typically keep a real counter, so this is how a cloned key gets noticed; many
synced passkeys always report `0`, which passes.

### Replay protection

An HMAC token is valid until its `exp`, so on its own nothing stops the same token — together
with an assertion signed over it — from being submitted twice. `Challenge.validate` therefore
consumes each challenge through a `ReplayGuard[F]`, and rejects a second use with
`"challenge already used"`.

- `ReplayGuard.inMemory` is enough when every verify request reaches the same process.
- With several instances (or serverless), implement `ReplayGuard` over a shared store — e.g.
  Redis `SET challenge 1 NX PXAT exp`, or an insert into a table with a unique key. Entries can
  be dropped after `exp`, since the token itself is rejected from then on.
- `ReplayGuard.disabled` turns the check off. Only use it if you accept replay within the TTL.

## Scala Native linking

The Native `SignaturePlatform` binds OpenSSL's `libcrypto` — **3.5 or newer** for ML-DSA. Consuming Native builds must link it
into the final binary, e.g. in your `project.scala` / build:

```
//> using nativeLinking -lcrypto
```

libcrypto must be available at link time (it usually already is via OpenSSL).

Because Native links the system libcrypto rather than bundling one, signature verification is
only as up to date as the OpenSSL installed where you build and run — keep it patched alongside
your other OS packages. (On the JVM, the JDK's own crypto provider is used.)

## Dependencies

scodec, jsoniter-scala-core, fs2 (pure hashing — no FFI), and cats-effect-std (for the
`Hashing`/`MonadCancelThrow`/`SecureRandom` typeclasses — the library itself is
`F[_]`-polymorphic). No CBOR or COSE parsing (assertions don't need it).

## License

Apache 2.0.
