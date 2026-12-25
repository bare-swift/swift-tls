# Test-parity exceptions

Per [RFC-0002](https://github.com/bare-swift/bare-swift/blob/main/rfcs/0002-test-parity-policy.md), this file records how the tests differ from upstream.

## Source: `rustls` 0.23.49

swift-tls ports the TLS 1.3 client of rustls (RFC-0060 D1): no TLS 1.2, no server, no resumption or 0-RTT, no client certificates, no ECH, no QUIC. The crate has 289 unit tests in `src/`; this file goes through the ones in scope. The crate's large integration suite (`rustls/tests/api.rs` and friends, in the git repository only) drives rustls's own server, which this port doesn't have. Its TLS 1.3 client checks are covered instead by `ClientStateMachineTests.swift`, against a scripted in-memory server (`Tests/TLSTests/Support/TestServer.swift`), and by `OpenSSLServerTests.swift`, against `openssl s_server`.

The crate's `src/testdata/` files are not in the published crate; the ones used here were taken from the git repository at tag `v/0.23.49` into `Tests/TLSTests/Fixtures/rustls/`.

### Ported (54)

- **`tls13/key_schedule.rs`** (2 of 2): `empty_hash`, `test_vectors`. The crate checks traffic keys by sealing zeros with them; the port compares the keys directly.
- **`crypto/tls13.rs`** (5 of 5): RFC 5869 cases 1 to 3, `test_salt_not_provided`, and `test_output_length_bounds`, which the port checks at the only place a caller picks an HKDF length, `exportKeyingMaterial`.
- **`msgs/deframer/mod.rs`** (9 of 9), with the crate's `deframer-*.bin` files.
- **`msgs/deframer/handshake.rs`** (5 of 5): `coalesce` and `append` are one test, since the port's joiner copies bytes instead of tracking spans in the receive buffer.
- **`enums.rs`** (2 of 2) and **`record_layer.rs`** (2 of 2). `test_has_decrypted` is checked through the client: a plain-text alert is read before the first decryption and not after.
- **`msgs/message_test.rs`** (1 of 7): `tls13_unpadded_message_rejects_protected_change_cipher_spec`.
- **`msgs/handshake_test.rs`** (20 of 47): random and session ID decoding (7); extensions with unparsed bytes or duplicates in ServerExtensions, CertificateEntry, CertificateRequest and NewSessionTicket (7); truncation of HelloRetryRequest and server extensions, and of every TLS 1.3 message a client reads (3); `cannot_read_message_hash_from_network`, `cannot_decode_huge_certificate` and `can_decode_server_hello_from_api_devicecheck_apple_com` (3).
- **`client/test.rs`** (7 of 18): `test_no_session_ticket_request_on_tls_1_3`, `test_no_renegotiation_scsv_on_tls_1_3`, `test_client_does_not_offer_sha1`, `test_client_rejects_hrr_with_varied_session_id`, `test_client_rejects_protected_change_cipher_spec`, `test_key_share_selection` and `selected_key_shares_are_sent_in_supported_groups_order`.
- **`msgs/enums.rs`** (1 of 2): `test_enums`, as name and value round trips.
- **`hash_hs.rs`** and **`msgs/codec.rs`** have no direct port (see below); their behaviour is covered by the RFC 8448 replay, which checks every transcript hash and length prefix byte for byte.

### Not ported, out of scope

- **TLS 1.2** (`tls12/mod.rs` 2, `crypto/tls12.rs` 3, `msgs/ffdhe_groups.rs` 1, and in `handshake_test.rs` the 3 `all_tls12_handshake_payloads` tests), and in `client/test.rs` `test_client_rejects_no_extended_master_secret_extension_when_require_ems_or_fips` (EMS is TLS 1.2) and `test_client_with_custom_verifier_can_accept_ecdsa_sha1_signatures` (SHA-1 signatures exist only in TLS 1.2).
- **The server side**: `server/test.rs` 13, `server/handy.rs` 11, `server/server_conn.rs` 2, `webpki/client_verifier.rs` 14, the ticketers (`crypto/ring/ticketer.rs` 8, `crypto/aws_lc_rs/ticketer.rs` 9), and in `handshake_test.rs` the 15 tests that decode a ClientHello and its extensions (SNI, PSK offers, status requests, extension order and duplicates, truncation) plus `wrapped_dn_encoding`. `message_test.rs`: `can_read_safari_client_hello_with_ip_address_in_sni_extension` decodes a ClientHello too.
- **Resumption and session storage**: `client/handy.rs` 4, `msgs/persist.rs` 3, `limited_cache.rs` 9, `suites.rs` 2 (`test_can_resume_to`, and `test_scs_is_debug`).
- **Client certificates and raw public keys**: in `client/test.rs`, the five `test_client_requiring_rpk_*` tests and `cas_extension_in_client_hello_if_server_verifier_requests_it` (the client sends no certificate_authorities extension).
- **Post-quantum hybrid key exchange**: in `client/test.rs` the three `hybrid_*` tests, and `msgs/enums.rs` `test_is_post_quantum`. X25519MLKEM768 is not offered: RFC-0060 D1 doesn't list it, and rustls's `ring` backend doesn't offer it either.
- **ECH, QUIC, certificate compression**: `client/ech.rs` 5, `crypto/aws_lc_rs/hpke.rs` 4, `crypto/ring/quic.rs` 6, `quic.rs` 1, `compress.rs` 4.
- **Signing keys** (`crypto/ring/sign.rs` 12, `crypto/aws_lc_rs/sign.rs` 15, `crypto/aws_lc_rs/mod.rs` 3, `x509.rs` 8): the client signs nothing; the test server signs with swift-crypto directly.
- **The crate's certificate verifier** (`webpki/server_verifier.rs` 7, `webpki/verify.rs` 2, `webpki/anchors.rs` 1, `webpki/mod.rs` 2, `verify.rs` 1): the verifier here is a thin layer over swift-webpki, whose own tests port rustls-webpki. Its use is tested end to end: untrusted, expired and wrong-host certificates, bad signatures and an unadvertised scheme, against both servers.
- **Rust plumbing**: `bs_debug.rs` 1, `vecbuf.rs` 4, `stream.rs` 3, `key_log_file.rs` 4 (no key log), `test_macros.rs` 1, `msgs/mod.rs` 1, `crypto/mod.rs` 1, `crypto/ring/kx.rs` 1, `error.rs` 6 (`Display` strings), `msgs/fragmenter.rs` 3 and `msgs/message/outbound.rs` 5 (borrowed-chunk fragmenting; the port fragments in `ClientConnection.sendEncrypted`, checked by the large-response and maximum-fragment tests), `msgs/handshake.rs` 2, `msgs/codec.rs` 1 and `hash_hs.rs` 5 (internal buffer types; see above), and in `handshake_test.rs` the `Debug`, `Clone` and `into_owned` tests (6) and `can_round_trip_all_tls13_handshake_payloads` (the client encodes none of the messages it reads). `message_test.rs`: `alert_is_not_handshake`, `construct_all_types`, `debug_payload` and `into_wire_format` test the crate's message enum.
- **`message_test.rs`: `test_read_fuzz_corpus`** reads the crate's fuzzing corpus, which is only in the git repository and couldn't be listed from the build environment. The hostile-input probe targets (RFC-0059) and `MutatedHandshakeTests.swift` cover the same ground: hostile records and handshake messages must fail with an error, never a crash.

## Differences from upstream

- **`refuses_certificate_ext_with_unknown_type`**: the crate's input has an unknown status type and also a stray byte after the extension. The crate decodes each extension as it reads it and reports the status type; this port reads the extension list first and reports the stray byte (`missingData`). The test checks the status type error without the stray byte, and that the crate's input fails.
- **`cannot_decode_huge_certificate`**: the crate's bytes are a TLS 1.2 certificate chain (its version-less `read`). The port checks the same 64 KiB limit on a TLS 1.3 Certificate message.
- **ECH retry configs** in a server's encrypted_client_hello extension are split into entries but their contents aren't decoded. The client never offers ECH, so any such extension is refused as unsolicited either way.
- **Errors where the crate's checks overlap.** The HelloRetryRequest checks for an empty cookie, an unknown extension and a duplicate extension are reached in the crate only through decoding errors (`IllegalEmptyValue`, `UnknownHelloRetryRequestExtension`, `DuplicateExtension`), and the tests expect the same. A TLS 1.3-only client that a server answers with TLS 1.2 gets `peerIncompatible(.serverDoesNotSupportTLS13)`, as in the crate.
- **RFC 8448 section 6** asks for a client certificate; the RFC's client sends one, and this client sends an empty Certificate. The replay skips that flight and checks the records after it, which don't depend on it.
- **RFC 8448 section 4** (resumption and 0-RTT) is not replayed.
- **RFC-0060 D5** lists "certificate chains up to 10 certificates". The crate has no count limit: a Certificate message is limited to 64 KiB, and swift-webpki allows at most 6 intermediates in a path and bounds the work of a search. The port keeps the crate's limits; the gate review amends D5.
