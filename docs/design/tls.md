# TLS settings

The roots a client trusts and the certificate it presents, where the caller sets them (#120). The TLS every client has, with the platform's roots and no client certificate, is in [baseline.md](../baseline.md), "TLS and protocol negotiation", and is unchanged when neither is set. Both are reqwest parity, so they need a design section and no measurement (`docs/scope.md`, Principle 3).

## Root certificates

### Problem

A server inside a company, or a test environment, has a certificate from a private CA. The platform does not trust that CA, and an app often cannot install it there. Another app wants the opposite: to trust its own CA and nobody else's.

### Constraints

- Platform-agnostic API: no `cfg` on a public item, and no rustls type in a signature, since rustls's major version would become part of the API.
- rustls with the platform verifier on every platform (scope, "Platform integration"), and one implementation of a concern per platform (Principle 2).
- `ClientBuilder::build` cannot fail (api.md, "Client and builder").
- rustls-platform-verifier takes extra roots (`Verifier::new_with_extra_roots`) everywhere except on Android, whose platform verifier has no way to add one. On no platform can it leave the platform's roots out.
- On Android it reports every refusal of the platform's trust manager as `UnknownIssuer`, whatever the reason ([android.md](android.md), "Platform verifier").

### Alternatives

For the API:

1. An opaque `Certificate`, read from DER or PEM, and two builder methods: one that adds roots to the platform's and one that replaces them.
2. rustls's `CertificateDer` or `RootCertStore` in the signature.
3. A caller-built `rustls::ClientConfig`, as reqwest's `tls_backend_preconfigured` takes.

For added roots on Android:

- (a) Ask the platform first, and verify against the added roots alone what the platform reports as `UnknownIssuer`.
- (b) Fail as `ErrorKind::Tls`, and send the app to its network security configuration.
- (c) Ignore the added roots.

For added roots elsewhere:

- (d) `new_with_extra_roots`.
- (e) The composition of (a), on every platform.

### Choice

1. `Certificate::from_der(&[u8]) -> Result<Certificate, Error>` reads one certificate, and `Certificate::from_pem(&[u8]) -> Result<Vec<Certificate>, Error>` every one in a file. Both check that it parses as X.509, and fail as `ErrorKind::Tls`. `ClientBuilder::extra_root_certificates` trusts them beside the platform's roots, and `ClientBuilder::only_root_certificates` in place of them. The two are one setting: the last call wins, as with `proxy` and `no_proxy`.

Extra roots go to the platform's verifier by (d), and on Android by (a), in `ExtraRoots` in `crates/euripos/src/platform/mod.rs`. What Android's behaviour comes to is in [android.md](android.md), "Platform verifier".

With only the given roots, rustls's WebPKI verifier checks the chain on every platform and the platform is not asked. Given none, the client trusts no server.

### Rationale

An opaque type leaves rustls free to change version under the API, which options 2 and 3 do not; option 3 also lets a caller drop the ALPN and provider the client depends on. Two named methods say at the call site whether the platform still counts, which a flag beside one method would not. Checking the certificate when it is read keeps `build` infallible and reports a bad file where it was opened.

On Android, (c) would accept a setting and not honour it, and (b) would make one public method fail on one platform. (a) makes it work there, and it is what rustls-platform-verifier itself does on Windows, where a second chain engine holds the extra roots. Its cost is that an added root also overrides the trust manager's other refusals, pins and Certificate Transparency among them, for the chains that root vouches for: the verifier does not pass on the reason, so the client cannot tell them apart. The caller named that root as trusted, no other chain is affected, and `extra_root_certificates` documents it. (e) would be one path for all, but it relies on the platform reporting every untrusted chain as `UnknownIssuer`; Apple's and Windows's verifiers report some as other errors, and theirs take extra roots directly.

Checking against roots the caller gave is not a second implementation of platform trust, so Principle 2 asks for no ADR. The platform verifier stays the only thing that answers whether the platform trusts a server, on every platform and in every client that does not replace the roots. The WebPKI verifier answers another question, whether a root the caller named vouches for the server, and runs only where the platform verifier cannot be asked it: for added roots on Android, and for replaced roots everywhere. Each question has one implementation per platform. Nor is it a departure from scope: a client with no root settings verifies as scope's table says, the settings are reqwest parity, which Principle 3 admits with a design section, and #120 asks for roots that replace the platform's.

A certificate that only an added root vouches for is not checked for revocation by the client on Android or Linux; a private CA that needs revocation has to use short-lived certificates there. The same holds for `only_root_certificates` on every platform.

### Validated by

`crates/euripos/tests/tls.rs`: `a_private_ca_is_trusted_only_once_its_root_is_given`, `an_extra_root_is_trusted_beside_the_platforms`, `the_last_choice_of_roots_wins`, and on Linux `extra_roots_keep_the_platforms_and_only_roots_drop_them`, where the platform's roots are set for the test. `an_https_request_goes_through_a_tunnel_opened_with_the_credentials` in `crates/euripos/tests/proxy/connect.rs` covers a private root through a proxy. `platform::tests::an_extra_root_*` cover the Android composition with a stand-in for the platform, handshakes over TLS 1.2 and 1.3 included; against Android's own trust store it is unverified until #166, which adds the scenarios to the app of #133.

## Client certificate

### Problem

A server that requires mutual TLS refuses a client that presents no certificate.

### Constraints

- As for root certificates: no `cfg` and no rustls type in the API, and `build` cannot fail.
- Over TLS 1.3 a client finishes its handshake before the server has judged its certificate (RFC 8446 §4.4.2 and §2), so a refusal arrives while the first request is under way.
- A private key must not reach a log.

### Alternatives

1. An opaque `Identity`, read from a PEM chain and a PEM key, set for the whole client.
2. The same from one PEM buffer holding both, as reqwest's `Identity::from_pem` takes.
3. An identity per origin.
4. PKCS #12, or a key held in the platform's key store.

For a refusal over TLS 1.3:

- (a) Report what is observed: `ErrorKind::Protocol`, the connection broke during the exchange, with the server's alert in the source where it arrived.
- (b) Recognise the alert and report `ErrorKind::Tls`.

### Choice

1. `Identity::from_pem(chain: &[u8], key: &[u8]) -> Result<Identity, Error>`, and `ClientBuilder::identity`. The key is PKCS #8, PKCS #1 or SEC1, unencrypted. It is checked against the first certificate at once when a crypto provider is at hand, which `crypto-ring` guarantees, and otherwise on the first `https` request. `Debug` prints neither the key nor the chain. Any server that asks is given the certificate, one a redirect leads to included.

A refusal is (a): `ErrorKind::Tls` over TLS 1.2 and `ErrorKind::Protocol` over TLS 1.3.

### Rationale

Certificates and keys mostly come as two files, and passing one file twice covers the rest, so option 1 takes both without joining buffers. Option 3 is a policy a caller can already have by giving each such origin a client of its own, as the documentation of `identity` advises; it can be added later. In option 4, PKCS #12 needs a decoder and its legacy ciphers, and a key store needs a signing callback per platform; neither has a request behind it.

(b) cannot be relied on. The alert is lost when the server closes the connection with the request unread, because the reset discards what the client had not read; and over HTTP/2 the `h2` crate keeps only the alert's text. A kind that depended on that race would be worse than one that does not. The request that was refused may be tried again on up to three new connections, since hyper can hand it back unsent ([baseline.md](../baseline.md), "Connection pool"); each is refused alike.

### Validated by

`crates/euripos/tests/tls.rs`, over TLS 1.2 and 1.3 and over HTTP/1.1 and HTTP/2: `a_server_that_requires_a_client_certificate_gets_the_identity` and `a_refused_client_certificate_fails_the_request`, for no certificate and for one from an untrusted CA. Also `a_server_that_asks_for_no_certificate_does_not_see_the_identity`, `an_identity_needs_a_certificate_and_its_own_key`, and `tls::tests::debug_shows_no_key_or_certificate`.
