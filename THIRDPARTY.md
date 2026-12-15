# Third-Party Material

## OpenSSL

The Kotlin/Native target of `krypt-primitive` binds the public headers of OpenSSL 3.5.10 (LTS), vendored unchanged in
`krypt-primitive/src/nativeInterop/openssl` with their source, signature and digests in `SOURCE` and `SHA256SUMS`. The
bindings generated from them are part of the native artifacts of `krypt-primitive`; no code of OpenSSL is. At run time
these artifacts link `libcrypto` of OpenSSL 3 dynamically, which the application or its system provides.

| Material | Used in | Source | License |
|---|---|---|---|
| The public headers of OpenSSL 3.5.10 | `krypt-primitive/src/nativeInterop/openssl` | [openssl/openssl](https://github.com/openssl/openssl/releases/tag/openssl-3.5.10) | [Apache License 2.0](krypt-primitive/src/nativeInterop/openssl/LICENSE.txt) |

The signatures and keys of `krypt-primitive/src/commonUnitTest/kotlin/com/davils/krypt/primitive/fixture` were made
with the command-line tool of OpenSSL; they are data, not material of OpenSSL.

The build and the tests depend on libraries under their own licenses; `gradle/verification-metadata.xml` records each
of them, and the Trivy license scan of `./gradlew check` checks them.
