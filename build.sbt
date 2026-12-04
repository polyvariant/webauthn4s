ThisBuild / tlBaseVersion := "0.3"
ThisBuild / organization := "org.polyvariant"
ThisBuild / organizationName := "Polyvariant"
ThisBuild / startYear := Some(2026)
ThisBuild / licenses := Seq(License.Apache2)
ThisBuild / developers := List(tlGitHubDev("kubukoz", "Jakub Kozłowski"))

ThisBuild / githubWorkflowPublishTargetBranches := Seq(
  RefPredicate.Equals(Ref.Branch("main")),
  RefPredicate.StartsWith(Ref.Tag("v")),
)

ThisBuild / scalaVersion := "3.3.9"
ThisBuild / tlJdkRelease := Some(11)
// The library still targets 11, but the ML-DSA provider it defaults to only exists from JDK 24
// (JEP 497) and in recent 17/21 updates' backport; on 11 every ML-DSA accept-test fails. CI tests
// on 25 (LTS), where it is certain to be present.
ThisBuild / githubWorkflowJavaVersions := Seq(JavaSpec.temurin("25"))
ThisBuild / tlFatalWarnings := false
ThisBuild / resolvers += Resolver.sonatypeCentralSnapshots

ThisBuild / mergifyStewardConfig ~= (_.map(_.withMergeMinors(true)))

// The Native signature FFI and fs2's Native hashing link OpenSSL (`-lcrypto`). ML-DSA needs
// OpenSSL 3.5+, and the runner's system OpenSSL is 3.0 (22.04 and 24.04 alike), so the Native job
// builds a pinned 3.5 LTS once (cached) and hands it to the link via OPENSSL_LIB_DIR (see
// nativeSettings below). (The old "EVP_get_digestbyname: null" failure was a digest-name issue,
// see Sha256Platform on Native.)
val opensslVersion = "3.5.9"
val opensslSha256 = "603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a"
val opensslPrefix = "${{ github.workspace }}/../openssl"

ThisBuild / githubWorkflowBuildPreamble ++= Seq(
  WorkflowStep.Use(
    UseRef.Public("actions", "cache", "v4"),
    name = Some(s"Cache OpenSSL $opensslVersion"),
    id = Some("openssl-cache"),
    cond = Some("matrix.project == 'rootNative'"),
    params = Map(
      "path" -> opensslPrefix,
      "key" -> s"openssl-$opensslVersion-$${{ matrix.os }}",
    ),
  ),
  WorkflowStep.Run(
    name = Some(s"Build OpenSSL $opensslVersion"),
    cond = Some(
      "matrix.project == 'rootNative' && steps.openssl-cache.outputs.cache-hit != 'true'"
    ),
    commands = List(
      s"curl -sSfL -o /tmp/openssl.tar.gz https://github.com/openssl/openssl/releases/download/openssl-$opensslVersion/openssl-$opensslVersion.tar.gz",
      s"echo '$opensslSha256  /tmp/openssl.tar.gz' | sha256sum -c -",
      "tar -xzf /tmp/openssl.tar.gz -C /tmp",
      s"cd /tmp/openssl-$opensslVersion",
      s"./Configure --prefix=$opensslPrefix --libdir=lib no-docs no-tests",
      "make -j\"$(nproc)\"",
      "make install_sw",
    ),
  ),
  WorkflowStep.Run(
    name = Some(s"Use OpenSSL $opensslVersion"),
    cond = Some("matrix.project == 'rootNative'"),
    commands = List(
      s"""echo "OPENSSL_LIB_DIR=$opensslPrefix/lib" >> "$$GITHUB_ENV""""
    ),
  ),
)

val commonSettings = Seq(
  scalacOptions ++= Seq(
    "-no-indent",
    "-Wunused:all",
  ),
  libraryDependencies ++= Seq(
    "org.scodec" %%% "scodec-core" % "2.3.3",
    "com.github.plokhotnyuk.jsoniter-scala" %%% "jsoniter-scala-core" % "2.43.0",
    "org.typelevel" %%% "cats-effect-std" % "3.7.1",
    "co.fs2" %%% "fs2-core" % "3.16.0",
    "org.scalameta" %%% "munit" % "1.3.6" % Test,
    "org.typelevel" %%% "munit-cats-effect" % "2.2.1" % Test,
  ),
)

lazy val webauthn4s = crossProject(JVMPlatform, NativePlatform)
  .crossType(CrossType.Full)
  .in(file("core"))
  .settings(
    name := "webauthn4s",
    commonSettings,
  )
  .nativeSettings(
    // macOS ships no libcrypto to link against. Locally, either the toolchain
    // provides one (nix devshell via clang's NIX_LDFLAGS, or LIBRARY_PATH), or
    // we fall back to brew's OpenSSL if installed. On Linux, `-lcrypto`
    // resolves against the system OpenSSL (libssl-dev) directly.
    //
    // OPENSSL_LIB_DIR overrides all of that with one specific libcrypto, for both the link (`-L`
    // is searched before the system dirs; LIBRARY_PATH is not, and loses to libssl-dev's
    // `libcrypto.so`) and the run (rpath, so the binary can't load the system 3.0 instead and fail
    // every ML-DSA case). CI uses it for its OpenSSL 3.5 build.
    nativeConfig := {
      val prev0 = nativeConfig.value
      val prev =
        sys
          .env
          .get("OPENSSL_LIB_DIR")
          .fold(prev0)(dir =>
            prev0.withLinkingOptions(prev0.linkingOptions ++ Seq(s"-L$dir", s"-Wl,-rpath,$dir"))
          )
      val brewOpenssl =
        if (scala.util.Properties.isMac)
          scala
            .util
            .Try(scala.sys.process.Process(List("brew", "--prefix", "openssl")).!!.trim)
            .toOption
            .filter(prefix => java.nio.file.Files.isDirectory(java.nio.file.Paths.get(prefix)))
        else
          None
      brewOpenssl
        .fold(prev)(prefix => prev.withLinkingOptions(prev.linkingOptions :+ s"-L$prefix/lib"))
    }
  )

lazy val root = tlCrossRootProject.aggregate(webauthn4s)
