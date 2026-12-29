# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `RTCPeerConnectionEvent::OnSelectedCandidatePairChangeEvent` carries the candidate pair that ICE selected,
  and fires again when the selection moves, as `selectedcandidatepairchange` does
  ([#494](https://github.com/webrtc-rs/rtc/issues/494)).
- `Depacketizer::finish_sample` fails if the last fragment of a unit is missing, and clears what is left of
  it ([#371](https://github.com/webrtc-rs/rtc/issues/371)). `H264Packet`, `H265Packet` and
  `Av1Depacketizer` implement it, and `SampleBuilder` calls it after each sample. By default it does
  nothing, so existing implementations need no change.
- `SettingEngine::network_types` and `SettingEngine::lite` tell the owner of the sockets what
  `with_network_types` and `with_lite` were set to
  ([webrtc#1038](https://github.com/webrtc-rs/webrtc/issues/1038)).
- **DTLS 1.3** (RFC 9147), without resumption and 0-RTT
  ([#149](https://github.com/webrtc-rs/rtc/issues/149)). It is on by default: a
  connection uses it if the peer has it, and DTLS 1.2 otherwise, also for the handshake in
  connectivity checks (SPED). `SettingEngineBuilder::with_dtls_version_range` sets the versions to
  allow, and `RTCTransportStats::tls_version` tells which one is used. The first DTLS retransmission
  is then after 400 ms instead of 1 second. A list for `with_dtls_cipher_suites` with suites of DTLS
  1.2 only leaves DTLS 1.3 out. In `rtc-dtls`, whose own default is DTLS 1.2 only,
  `ConfigBuilder::with_version_range` sets the versions, `with_cookie_exchange` says whether a server
  makes clients prove their address, `with_named_curves` sets the groups of the key exchange,
  `Endpoint::update_keys` changes the keys of a connection, and `State::version` tells the version.
- The hybrid key exchange X25519MLKEM768 (RFC 10024) for DTLS 1.3
  ([#149](https://github.com/webrtc-rs/rtc/issues/149)), which protects traffic recorded today from
  quantum computers of the future. It is on by default, but only used if the client has sent a key for
  it, as Chrome does. `SettingEngineBuilder::with_dtls_named_curves` sets the groups and their order,
  as `ConfigBuilder::with_named_curves` does in `rtc-dtls`. In `rtc-crypto` it is
  `KeyExchangeAlgorithm::X25519MlKem768` with the new `RTCCrypto::respond_key_exchange`. A custom
  provider without it needs no change. The Ring provider takes ML-KEM from the `ml-kem` crate, which
  has not been audited.
- `rtc-crypto` has what DTLS 1.3 needs ([#149](https://github.com/webrtc-rs/rtc/issues/149)):
  SHA-384 and HMAC-SHA-384, RSA-PSS signatures, HKDF (`hkdf_extract`, `hkdf_expand`,
  `hkdf_expand_label`), the record number mask (`new_record_number_mask`) and `record_nonce`. It also
  has the TLS 1.2 PRF (`tls12_prf`) and the CBC record protection of TLS 1.2 (`new_tls12_cbc`). A
  custom provider needs no change: the new methods of `RTCCrypto` have defaults, which use the
  provider's HMAC and CBC or report an unsupported algorithm. The exception is one that wraps another
  provider and passes on its `supports`: it has to pass on `new_record_number_mask` and
  `respond_key_exchange` too, or DTLS 1.3 handshakes fail.
- The statistics types are `Clone`, and `SystemInstant` of `rtc-shared` has `checked_from_epoch`, `at`
  and `at_unix`.
- `RtxReceiverInterceptor` and `Slot::RtxReceiver` turn RTX packets back into the packets they carry
  before the NACK generator and the jitter buffer. `configure_nack` adds it.
- `FlexFec03SendBuilder::with_loss_adaptation` lets the number of FlexFEC repair packets follow the
  loss that the congestion controller measures, down to none on a path without loss
  ([#442](https://github.com/webrtc-rs/rtc/issues/442)). An interceptor can read the loss from the
  new `Attribute::PacketLoss`, and set the protection at runtime with `Attribute::FecProtection`.
- `PacerBuilder::with_headroom` lets the pacer empty its queue faster than the target rate, and
  `PacerBuilder::with_max_queue_time` limits how long it holds a packet
  ([#440](https://github.com/webrtc-rs/rtc/issues/440)). `configure_congestion_control` sets them
  to 2.5 and 2 s.
- **Several frames in one RTP packet**, for payload formats that allow it, such as mpeg4-generic
  (RFC 3640) ([#323](https://github.com/webrtc-rs/rtc/issues/323)). `Payloader::payload_frames`,
  `Packetizer::packetize_frames` and `Depacketizer::depacketize_frames` take or return `Frame`s,
  and `SampleBuilder` gives a sample for each frame. By default they do the same as `payload`,
  `packetize` and `depacketize`, so existing implementations need no change.
- `SettingEngineBuilder::with_ice_restart_credentials` takes a function that provides the ICE
  credentials for each ICE restart ([webrtc#1001](https://github.com/webrtc-rs/webrtc/issues/1001)).
- **`RTCTrackEvent::OnMute` and `RTCTrackEvent::OnUnmute`**
  ([#382](https://github.com/webrtc-rs/rtc/issues/382)). A remote track is muted when a session
  description stops this side receiving on its transceiver, as when the remote peer sets the
  media section to `inactive`, or when an RTCP BYE names one of its SSRCs (W3C webrtc-pc,
  "process the removal of a remote track"). Media arriving again on a transceiver that can
  receive unmutes it. Only a track the application saw open is muted or unmuted.
- **Configurable SCTP retransmission timeout**
  ([#402](https://github.com/webrtc-rs/rtc/issues/402)).
  `SettingEngineBuilder::with_sctp_rto(initial, min, max)` sets RFC 9260's RTO.Initial, RTO.Min
  and RTO.Max for data channels, and `rtc-sctp` gains `RtoConfig` and
  `TransportConfig::with_rto`. A data channel that sends small, sparse messages rarely has enough
  in flight for fast retransmit, so a lost message waits for the RTO, and repeated losses double
  it up to the configured maximum. This maximum caps both the measured RTO and retransmission
  backoff for DATA, INIT, COOKIE ECHO, SHUTDOWN and RE-CONFIG. The RTO defaults remain 1 s
  initial, 1 s minimum and 60 s maximum, as recommended by RFC 9260 §16.
- **TURN over TLS building blocks (`turns:` URLs, RFC 7065)**
  ([webrtc#1005](https://github.com/webrtc-rs/webrtc/issues/1005),
  [webrtc#848](https://github.com/webrtc-rs/webrtc/issues/848)). The new `rtc_turn::tls` module
  holds the TLS configuration (`TurnTlsConfig` built from `TurnTlsTrust::Roots` or
  `TurnTlsTrust::Verifier`; nothing is trusted by default), the server name checked against the
  certificate (`TurnTlsServerName`), and a Sans-I/O client session, `TurnTlsHandshake` and then
  `TurnTlsStream`, that takes and returns bytes and reports how the connection ended as
  `TurnTlsClosed`. It re-exports the rustls it takes as `rtc_turn::tls::rustls`.
  `TurnTlsConfig::new` uses the built-in crypto provider, `ring` or `aws-lc-rs`;
  `TurnTlsConfig::with_crypto_provider` takes any rustls `CryptoProvider`, and
  `TurnTlsConfig::with_stun_turn_alpn` offers the `stun.turn` ALPN ID (RFC 7443).
  `SettingEngineBuilder::with_turn_tls` and `SettingEngine::turn_tls` hold the configuration an
  I/O layer uses for `turns:` servers; `rtc` itself opens no connection.
- **A rejected TURN Allocate carries the server's STUN error code**
  ([webrtc#1005](https://github.com/webrtc-rs/webrtc/issues/1005),
  [webrtc#848](https://github.com/webrtc-rs/webrtc/issues/848)). `rtc_turn::client::Client`
  reports an Allocate answered with an error response as `Event::AllocateError` with the new
  `shared::error::Error::ErrTurnAllocateRejected { code, reason }`: the STUN error code and the
  server's reason phrase, for authenticated and anonymous Allocates alike. Its `Display` is
  `Allocate rejected with STUN error {code}: {reason}`; an authenticated rejection used to be
  `Error::Other` with the text `"{message type} (error {code}: {reason})"`, so code that matched
  that string must match the variant instead.
- **SPED: the DTLS handshake can ride ICE connectivity checks**
  ([draft-hancke-webrtc-sped](https://datatracker.ietf.org/doc/draft-hancke-webrtc-sped/),
  [rtc#325](https://github.com/webrtc-rs/rtc/issues/325)). With
  `SettingEngineBuilder::with_ice_sped(IceSpedMode::Negotiated)` each peer advertises
  `a=ice-options:sped`, and when both did, the DTLS client starts with ICE and its flights travel
  in the STUN Binding requests and responses, so the handshake can be complete by the time a pair
  is selected. The non-standard interoperability mode
  `IceSpedMode::InBand` can probe peers even when their SDP omits `sped`, contrary to
  draft-01 §3.3.2.1. The default,
  `IceSpedMode::Disabled`, leaves the SDP and every datagram unchanged.
  `RTCDtlsTransport::ice_sped_outcome` reports whether the handshake was carried and, if not, why.
- Two of the pieces SPED is built from are public for standalone users: `rtc_stun::dtls_in_stun` (the
  `DTLS-IN-STUN` and `DTLS-IN-STUN-ACK` attributes), and
  `rtc_dtls::Endpoint::set_handshake_retransmission` / `poll_handshake_flight` for handing
  handshake flights to a carrier outside DTLS. The part in `rtc-ice` is hidden from the docs, and the
  stability policy does not cover it.
- **SNAP: data channels can come up without the SCTP handshake**
  ([draft-hancke-tsvwg-snap](https://datatracker.ietf.org/doc/draft-hancke-tsvwg-snap/)). With
  `SettingEngineBuilder::with_sctp_snap(SctpSnapMode::Enabled)` each peer puts its SCTP INIT chunk
  in an `a=sctp-init` attribute of the data section, and when both did, the association is
  established as soon as DTLS is, two round trips sooner. The default, `SctpSnapMode::Disabled`,
  writes and reads nothing, and a peer that does not answer with the attribute gets the handshake
  as before. `RTCSctpTransport::snap_outcome` reports which happened and why. A later description
  must repeat the INIT the association was started from; replacing the association to negotiate
  a new one is not supported.
- `rtc_sctp::Endpoint::connect_with_snap` starts an association from a `LocalInit` and the
  peer's `RemoteInit` with no packets exchanged, for callers that carry the INIT chunks out of
  band themselves. `TransportConfig::with_remote_sctp_port` sets the peer's port for it.
- `rtc_sctp::TransportConfig::with_data_channel_buffer_accounting` enables application-byte
  accounting for data channels. `TransportConfig::data_channel_buffer_accounting` reports
  the setting. Standalone SCTP still counts all payload bytes by default.
- `SettingEngineBuilder::with_sctp_max_inbound_streams` limits the inbound SCTP streams, and so
  the data channels, a peer can use. It applies with SNAP too: the INIT in `a=sctp-init` carries
  it.
- `RTCCrypto::new_hmac` returns a keyed `Mac` whose key schedule is derived once, mirroring the
  existing keyed cipher factories. It replaces the removed one-shot `hmac`/`verify_hmac`.
- **New `rtc-crypto` crate: a provider-neutral cryptographic API**
  ([webrtc#839](https://github.com/webrtc-rs/webrtc/issues/839),
  [rtc#128](https://github.com/webrtc-rs/rtc/issues/128)). `RTCCryptoProvider` bundles an
  `RTCCrypto` operations trait and an `RTCRandom` CSPRNG. Two built-in providers ship,
  `RingProvider` and `AwsLcRsProvider`, and applications can supply their own — for OpenSSL, a
  FIPS-validated module, an HSM, or a platform backend — by implementing the public traits. A
  conformance suite, the file `rtc-crypto/tests/support/conformance.rs`, tests any implementation against
  the same RFC vectors the built-ins pass.
- `SettingEngineBuilder::with_crypto_provider` selects the provider per peer connection. Two peer
  connections in one process may use different providers. There is no process-global provider to
  install.
- Explicit provider constructors on the standalone protocol crates:
  `rtc_dtls::ConfigBuilder::with_crypto_provider`, `rtc_srtp::Context::new`, and
  `MessageIntegrity::{new_raw,new_short_term,new_long_term}_integrity_with_provider`.
- Provider-neutral certificate construction: `RTCCertificate::generate`,
  `RTCCertificate::generate_from_signing_key`, and `RTCCertificate::from_pkcs8`.
  `CertificateParams` and `CertificateDer` are in `rtc::peer_connection::certificate`, so callers need no
  dependency on `rcgen` or `rustls` to name them.
- DTLS record-protection benchmarks (`cargo bench --package rtc-dtls --bench record_protection`)
  and SRTP AEAD plus context-construction benchmarks, all reporting each enabled provider under
  identical inputs and separating one-time key-schedule cost from per-packet cost.
- `rtp::Header::padding_size`, the number of padding octets of an RTP packet
  ([#327](https://github.com/webrtc-rs/rtc/issues/327)). `Packet::unmarshal` sets it, and
  `Packet::marshal` writes that many, so that a received packet keeps its padding and an
  application can send bandwidth probes of the size it chooses. With `padding` set and a
  `padding_size` of 0, the payload is padded to a multiple of four octets as before. Set it with
  `Header::with_padding_size`.
- `H264Payloader::with_preserve_nalus` sends AUD, filler data, SPS and PPS NAL units on their own
  and in input order, instead of dropping AUD and filler data and aggregating SPS and PPS into a
  STAP-A. The depacketized access unit is then the one that was packetized. Off by default.
- `rtc_ice::Agent::new_with_nat_1to1_ips` builds an agent with 1:1 NAT mappings
  ([webrtc#985](https://github.com/webrtc-rs/webrtc/issues/985)), leaving `AgentConfig` as it was.
- `MIME_TYPE_RED` for redundant audio (RFC 2198), which is not registered by default. Register it with
  the payload types it wraps, e.g. `audio/red` with `111/111` next to Opus on 111. It needs the clock
  rate of the codecs it wraps, and is not offered otherwise.
- `rtp::codec::red` packetizes and unpacks redundant audio (RFC 2198,
  [#443](https://github.com/webrtc-rs/rtc/issues/443)). `RedPayloader` adds the previous frames to
  each packet, and `depacketize_packet` returns every frame of a packet with its own timestamp.
  `RTCRtpCodec::payloader` supports `audio/red`: call it on the negotiated codec, whose format has the
  payload type of the wrapped codec. The new `Payloader::payload_frames_at` tells a payloader the
  timestamp; it has a default.

### Changed

- TURN over TLS runs on the crypto providers of rtc-crypto, as the rest of the library does, and no longer on a
  backend of rustls. An application that uses rustls itself, with another backend, doesn't panic any more with "Could
  not automatically determine the process-level CryptoProvider". Certificates with a P-521 or an ML-DSA key are no
  longer accepted with `aws-lc-rs`; they never were with `ring`.
- `rtc_turn::tls::default_provider` returns the provider as rustls takes it, for a certificate verifier of rustls.
- TURN over TLS uses the post-quantum key exchange X25519MLKEM768 (RFC 10024) with `ring` too, if the server has it.
  With both crypto features on, `TurnTlsConfig::new` uses `ring` and no longer `aws-lc-rs`, as the rest of the
  library does.
- **BREAKING:** the variants with named fields of `sctp::Event`, `sctp::StreamEvent`, `turn::server::Event` and
  `DataChannelOutput` are `#[non_exhaustive]`. A pattern needs `..`.
- The crates state the oldest Rust they support, which is 1.89. `docs/semver.md` says what the stability policy
  covers: Cargo features, the Rust version, and variants with named fields.
- **BREAKING:** `Context::new` of rtc-srtp takes four arguments. Set the replay protection of a context that
  decrypts with the new methods `with_srtp_replay_protection` and `with_srtcp_replay_protection`.
- **BREAKING:** the numbers of rtc-sdp have a fixed size instead of `isize`: `u64` for `Version`, `u16` for
  `RangedPort::value`, `u8` for `Address::ttl`, and `u32` for the two `range` fields. A negative number of ports
  in an `m=` line is a parse error now.
- **BREAKING:** the four `with_donl` methods in `codec::h265` of rtc-rtp are named `set_donl`.
- **BREAKING:** `H26xReader::new`, `H26xSampleReader::new` and `H26xWriter::new` of rtc-media take the new enum
  `H26xCodec` instead of a `bool`.
- **BREAKING:** `SignatureScheme` of rtc-dtls is named `SignatureSchemeId`. It is the number on the wire.
  `SignatureScheme` of rtc-crypto keeps its name.
- **BREAKING:** rtc-ice names the role of an agent with the new enum `Role` instead of a `bool`. This changes
  `Agent::role`, `Agent::set_role`, `Agent::start_connectivity_checks` and `Event::RoleChange`.
  `AgentConfig::role` and `with_role` replace `is_controlling` and `with_is_controlling`.
- **BREAKING:** `Association::poll_transmit` of rtc-sctp returns the packets as `Vec<Bytes>`. The enum
  `Payload` is removed.
- **BREAKING:** the getters of `AssociationStats` of rtc-sctp take `&self` and are named without `get_`, such as
  `num_datas`. Only the association changes the counters now.
- **BREAKING:** `DataChannel::poll_write` of rtc-datachannel returns the new enum `DataChannelOutput`: a message
  to send, a stream to reset, or a threshold to set. A close and a threshold were messages with the types 0x00
  and 0x01 before, which RFC 8832 reserves. `Message`, `MessageType` and the modules
  `message_channel_close` and `message_channel_threshold` no longer have them. The two setters of thresholds
  return nothing.
- **BREAKING:** The TURN client does no DNS lookup any more. `stun_serv_addr` and `turn_serv_addr` of its
  `ClientConfig` are `Option<SocketAddr>` instead of strings, so the application looks up the name. `rto:
  Option<Duration>` replaces `rto_in_ms`. `Client::new` returns the new `Error::ErrAddressFamilyMismatch` if a
  server is not of the address family of `local_addr`. `shared::util::lookup_host` is removed.
- **BREAKING:** `Attributes::get` of rtc-stun returns an `Option<RawAttribute>` instead of
  `(RawAttribute, bool)`.
- **BREAKING:** `SettingEngineBuilder::with_ice_timeouts` is replaced by `with_ice_disconnected_timeout`,
  `with_ice_failed_timeout` and `with_ice_keepalive_interval`. The three arguments were easy to swap. The
  docs of all setters that take an `Option` say what `None` means.
- `configure_twcc_receiver_only`, which is one of the default interceptors, and `configure_twcc_sender_only`
  register the header extension of TWCC for that direction only. So with the defaults, a media section that
  only sends has no `a=extmap` line for it. `MediaEngine::register_header_extension` adds the direction to
  that of an extension that is already registered. It replaced it.
- `RTCRtpSender::write_rtp` leaves out header extensions that are not negotiated for sending, as those of a packet
  forwarded from another connection. It refused such a packet with `Error::ErrHeaderExtensionNotFound`.
- **BREAKING:** `MediaEngine::get_header_extension_id` returns an `Option<NegotiatedHeaderExtension>`, which is
  `None` if the extension was not negotiated. It returned `(0, false, false)`.
- **BREAKING:** `configure_nack` and `configure_rtcp_reports` return a `Result<Registry>`, as the other
  functions that configure interceptors do.
- **BREAKING:** `RTCRtpTransceiverId` and `RTCDataChannelId` are types of their own, as `RTCRtpSenderId`
  and `RTCRtpReceiverId` are. They were both `usize`, so one could be passed as the other. The number in
  them is private: take an id from the object, an event or `RTCPeerConnection::get_transceivers`, and
  print it with `{:?}`. They have no order, so keep them in a `HashMap`, not in a `BTreeMap`.
- **BREAKING:** `RTCConfigurationBuilder::with_peer_identitys` is now called `with_peer_identity`, and
  `Kind::Unknow` of `rtc-shared` is called `Unknown`.
- **BREAKING:** a `Depacketizer` of `rtc-rtp` is `Send`, `Sync` and `Debug`, as a `Payloader` is. A type
  that implements it may need `#[derive(Debug)]`.
- **BREAKING:** `CertificateParams` is a type of rtc, in `rtc::peer_connection::certificate` and
  `rtc_dtls::crypto`, and not the one of `rcgen` any more. It has the names and the validity of a
  certificate. Code that only calls `CertificateParams::new` needs no change, and the certificates that
  `RTCCertificate::generate` makes stay as they were. An application that sets anything else, such as the
  distinguished name, makes the certificate itself and passes it to `RTCCertificate::from_pkcs8`,
  `from_signing_key` or `from_pem`. A certificate of `generate_from_signing_key` now takes its serial
  number from the public key instead of from its hash, and so also works without a built-in crypto
  provider.
- **BREAKING:** `ConfigBuilder::with_roots_cas` and `with_client_cas` of `rtc-dtls` take certificates in
  DER, a `Vec<CertificateDer>`, instead of a `RootCertStore` of rustls. `ConfigBuilder::build` returns an
  error if one cannot be parsed.
- **BREAKING:** `TurnTlsTrust::Roots` takes a `Vec<CertificateDer>` instead of a `RootCertStore` of rustls.
  A certificate that cannot be parsed is the new `TurnTlsConfigError::InvalidTrustAnchor`. `rtc_turn::tls`
  has `CertificateDer`, and `PemObject` to read it from PEM.
- **BREAKING:** `Ein` and `Eout` of an `Interceptor` are `TaggedInterceptorEvent` instead of `()`: an
  `InterceptorEvent` and its time. There are no events yet, so an interceptor only has to name the type:
  `impl Protocol<TaggedPacket, TaggedPacket, TaggedInterceptorEvent>` with
  `type Eout = TaggedInterceptorEvent`.
- **BREAKING:** `Attribute::TargetBitrateChanged`, `PacketLoss` and `FecProtection` have one value each,
  a `TargetBitrate`, a `PacketLoss` or a `FecProtection`, which can get more fields later.
- **BREAKING:** `PacketReport::twcc_sequence_number` of `rtc-interceptor` is an `Option`, which is `None`
  for a packet without one. `is_twcc` and `with_is_twcc` are removed.
- **BREAKING:** `RTCDataChannelEvent::OnError` says what went wrong: it has an
  `RTCDataChannelErrorEvent` with the channel and an `RTCError`, as in W3C webrtc-pc §11.
  `RTCErrorDetailType` tells a transport that was closed with an error from a channel without a stream.
- **BREAKING:** `RTCTrackEvent::OnClose` is now called `OnEnded`, as the event is in W3C mediacapture
  and in the `webrtc` crate.
- **BREAKING:** the optional members of the statistics are `Option`s, as in W3C webrtc-stats. A value
  that rtc does not know is `None`, and is missing in the JSON. It was 0 or an empty string, which
  could not be told from a real one. The members that are only for video or only for audio are `None`
  in a stream of the other kind. `RTCMediaSourceStats::track_id` is now called `track_identifier`,
  `RTCIceCandidateStats::priority` is a `u32`, `RTCIceCandidatePairStats::bytes_discarded_on_send` is
  a `u64`, and `RTCCodecStats` has the required `transport_id`.
- **BREAKING:** the timestamps in the JSON of the statistics are in milliseconds, as those of a browser.
  They were in seconds. The compiler does not tell: check what reads this JSON. JSON that was saved
  before is read with wrong times.
- **BREAKING:** `remote-inbound-rtp` and `remote-outbound-rtp` statistics, and the `remote_id` that names
  them, appear with the first report of the remote, not before it.
- **BREAKING:** optional members and nullable attributes of W3C webrtc-pc are `Option`s:
  `RTCRtpEncodingParameters::codec` and `max_bitrate`, `RTCRtpCodingParameters::rid`, and
  `RTCRtpContributingSource::audio_level`. An encoding without a codec has `None` instead of an empty
  `RTCRtpCodec`, which is an error now, like an empty RID (RFC 8851 §10). The `with_` methods take
  the same values as before.
- **BREAKING:** `RTCRtpEncodingParameters::active` is `true` by default, as in W3C webrtc-pc.
- **BREAKING:** `RTCRtpTransceiverDirection::Stopped`: `RTCRtpTransceiver::direction` returns it from `stop`
  on, and `current_direction` once a negotiation has rejected the media section. It cannot be set.
- **BREAKING:** `RTCRtpTransceiver::current_direction` returns an `Option`, which is `None` if the
  transceiver was never negotiated, and `RTCRtpTransceiver::mid` returns `Option<&str>`.
- **BREAKING:** `ReceptionReport::total_lost` and `with_total_lost` of `rtc-rtcp` are `i32`, as the loss
  is negative if a receiver got more duplicates than it lost packets (RFC 3550 §6.4.1). A number that
  does not fit into the 24 bits of the packet is written as the nearest one that does, and
  `Error::InvalidTotalLost` is gone.
- **BREAKING:** `DTLSConn::write` of `rtc-dtls` takes the time.
- **BREAKING:** `rtc-dtls` names a signature scheme by its 16-bit code point, as DTLS 1.3 does
  ([#149](https://github.com/webrtc-rs/rtc/issues/149)). `SignatureScheme`, now `SignatureSchemeId`,
  has `Unknown` for others and converts from and to `u16`. RSA-PSS now works when `with_signature_schemes` names it; it is not
  offered by default. `State::cipher_suite_id` replaces `State::cipher_suite`, and
  `DTLSConn::read` takes the time.
- **BREAKING:** `rtc-dtls` leaves all cryptography to the crypto provider. A self-signed certificate
  is made with a key of the provider, and a certificate chain is checked with the provider's
  signature verification, where rcgen and rustls used ring or aws-lc-rs whatever the provider was.
  `Certificate::generate_self_signed_with_alg` takes a `rtc_crypto::SignatureScheme` instead of an
  rcgen algorithm. The new `Certificate::generate_from_params` and `Certificate::self_signed` take
  `CertificateParams`. With aws-lc-rs, chains signed with P-521, ECDSA with SHA-512 or
  ML-DSA no longer verify. This does not affect WebRTC, which compares fingerprints.
- **`RTCTransportStats::tls_version` is `FEFD` for DTLS 1.2**, where it was `DTLS 1.2`. W3C
  webrtc-stats has the version as four upper case hexadecimal digits.
- `NackGeneratorInterceptor` requests a packet as soon as it is missed, and again after about one
  round-trip time, measured from the answers over RTX, instead of every 100 ms (RFC 4588 §6.3;
  [#444](https://github.com/webrtc-rs/rtc/issues/444)). It gives up after 100 requests, where it had
  no limit, and sets no timer while nothing is missing. `NackGeneratorBuilder::with_interval` still
  gives a fixed cycle, and `with_max_nacks_per_packet(0)` no limit.
- **BREAKING:** `Registry::build` returns a `Result`. There is no error yet: this leaves room for one
  after 1.0. `RTCPeerConnectionBuilder::build` passes it on.
- **BREAKING:** an interceptor of an application is placed next to a named `Slot`, with
  `Slot::app_side(distance)` or `Slot::wire_side(distance)`, and no longer at a number. `Registry::with`
  takes a `Slot` or such a `Place`, and `Registry::slots` returns places. For example,
  `Slot::from(6_500)` is now `Slot::FecDecoder.app_side(1)`, and `Slot::from(14_000)` is
  `Slot::App.wire_side(1)`. `Slot::Wire` and `Slot::App` are the two ends of a chain, and hold no
  interceptor themselves.
- **Every public struct and enum is `#[non_exhaustive]`**, in `rtc` and in all its subcrates
  ([#448](https://github.com/webrtc-rs/rtc/issues/448)), so that a field or variant can be added
  without a breaking release. Code outside these crates changes as follows:
  - A struct is no longer built with a literal, not even with `..Default::default()`. Start from
    `default()`, or from `new(..)` where the type has no default, and call the `with_` methods or
    set the public fields: `RTCIceServer::default().with_urls(urls)`,
    `TaggedRTCMessage::new(now, message)`. A `with_` method takes the inner value of an `Option`.
  - A wrapper is built with `new`, such as `AssociationHandle::new(0)`, except
    `TransactionId::from_bytes`; a unit struct with `default()`.
  - A pattern that names a struct's fields ends in `..`.
  - A `match` on any public enum needs a `_` arm. This now includes the enums that were left
    exhaustive on purpose, such as `EcnCodepoint`, `Role`, `Side` and `SymbolTypeTcc`.

  Clippy's `exhaustive_structs` and `exhaustive_enums` lints reject a new public type without the
  attribute.
- **`sansio` 2.0: `Protocol::close` takes the time**
  ([#341](https://github.com/webrtc-rs/rtc/issues/341)). `RTCPeerConnection`, `Interceptor` and the
  ICE, STUN, TURN and mDNS types are closed with `close(now)`, and an implementation of
  `Interceptor` that overrides `close` takes the parameter. The final SCTP data and ABORT and the
  DTLS `close_notify` are stamped with it, instead of with the last instant the peer connection had
  been given. `DataChannel` in `rtc-datachannel`, whose time is `()`, is
  closed with `close(())`.
- Closing an ICE agent emits `Event::ConnectionStateChange(Closed)` again, so a peer connection that
  is closed raises `OnIceConnectionStateChangeEvent(Closed)`. The event had been dropped since 0.21,
  as `close` had no time to stamp it with.
- `rtp::Packet::unmarshal` returns `Error::WrongPadding` for a packet whose padding bit is set and
  whose padding count is 0 ([#327](https://github.com/webrtc-rs/rtc/issues/327)). The count includes
  the octet that holds it (RFC 3550 section 5.1), so such a packet is malformed; its last octet used
  to be taken for payload. A peer connection drops such a packet with a warning.
- `RTCRtpTransceiver::set_codec_preferences` no longer adds RTX, RED and FEC codecs that the
  preferences leave out ([#328](https://github.com/webrtc-rs/rtc/issues/328)). The W3C text has the
  method "disable the negotiation of specific codecs (including RTX/RED/FEC)". **An application that
  prefers only, say, VP8 loses retransmission unless it lists VP8's RTX codec too.** Preferences of
  only such codecs, with one payload type for different codecs, or with a payload type that is not 0
  to 63 or 96 to 127 (RFC 5761 section 4) are refused with `InvalidModificationError`. Without
  preferences nothing changes: a track's codec still brings its repair codecs along.
- `get_capabilities` of `RTCRtpSender` and `RTCRtpReceiver` returns the media engine's codecs of the
  kind ([#328](https://github.com/webrtc-rs/rtc/issues/328)), not the codecs in use, of which there
  were none before negotiation.
- The ICE agent replaces each reflexive local candidate with its base when it forms the checklist,
  and drops the pairs that become redundant (RFC 8445 §6.1.2.4)
  ([webrtc#985](https://github.com/webrtc-rs/webrtc/issues/985)). A server reflexive candidate,
  gathered from STUN or from a 1:1 NAT mapping, is still advertised, but checks go only from its
  base, so `get_stats` no longer reports a srflx candidate pair beside its host pair.
- Local candidates are redundant only when both their address and their base are equal (RFC 8445
  §5.1.3). Two local bases behind one external address both stay usable; the address is signaled
  once.
- With `MulticastDnsMode::QueryAndGather`, a server reflexive candidate whose base is the mDNS-hidden
  host is signaled with `raddr 0.0.0.0 rport 9` (`::` for IPv6), as RFC 8839 §5.1 specifies for a
  related address kept private. `Candidate::related_address` returns these values; `base_addr`
  still returns the base.
- DTLS handshake retransmissions now use exponential backoff per
  [RFC 6347 §4.2.4.1](https://www.rfc-editor.org/rfc/rfc6347#section-4.2.4.1).
  With the default one-second initial timeout and seven retries, an unanswered
  first flight now times out after 183 seconds instead of eight. Use
  `SettingEngineBuilder::with_dtls_flight_interval` and
  `with_dtls_maximum_retransmit_number` to tune the initial timeout and retry limit.
- **The ICE candidate error event has a typed cause**
  ([webrtc#1005](https://github.com/webrtc-rs/webrtc/issues/1005),
  [webrtc#848](https://github.com/webrtc-rs/webrtc/issues/848)). The new
  `RTCIceCandidateErrorCause` (`#[non_exhaustive]`) says why gathering from a STUN or TURN server
  failed. `RTCPeerConnectionIceErrorEvent::new(url, local, cause)` fills the W3C fields from it:
  `error_code` is the server's STUN error code for a rejected allocation and 701 otherwise, and
  `error_text` a fixed description. `RTCPeerConnectionIceErrorEvent::cause()` reads the cause back
  from `error_code` and `error_text`, and returns `None` for an event whose values match no cause.
  The event's fields and `Default` are unchanged.
- An SCTP receiver counts each held chunk at least 256 bytes against its receive buffer, so a burst
  of more than about buffer/256 unread small messages is dropped and retransmitted rather than held.
- **No library code resolves a default crypto provider.** `crypto::default_provider()` is now
  called in exactly one place — peer-connection construction — where the application either
  supplied one via `SettingEngineBuilder::with_crypto_provider` or gets the feature-selected built-in.
  Every constructor below that takes an `Arc<dyn RTCCryptoProvider>` from its caller, so a
  `--no-default-features` build fails at configuration time instead of deep inside a handshake.
  The `*_with_provider` constructor pairs are collapsed into single provider-taking constructors
  (`Context::new`, `Client::new`, `Agent::new`, `Certificate::generate_self_signed`,
  `Certificate::from_pem`, `RTCCertificate::from_pem`, `RTCCertificate::get_fingerprints`). Those of
  `MessageIntegrity` keep the names with `_with_provider`. `Default` impls that resolved a provider — `HandshakeConfig`,
  `rtc_dtls::State`, `Agent`, `RTCDtlsTransport` — are removed in favour of those constructors,
  and `ConfigBuilder::build` errors when no provider was configured rather than inventing one.
- Each protocol crate re-exports the crypto API (`rtc_srtp::crypto`, `rtc_stun::crypto`,
  `rtc_ice::crypto`, `rtc_turn::crypto`, `rtc_dtls::crypto_provider`) so standalone users can name
  `Arc<dyn RTCCryptoProvider>` without a direct `rtc-crypto` dependency.
- **`crypto-ring` and `crypto-aws-lc-rs` Cargo features are now additive.** Enabling both builds successfully
  and is covered in CI. Previously each of `rtc`, `rtc-dtls`, `rtc-srtp`, and `rtc-stun` carried a
  `compile_error!` rejecting the combination, which made an otherwise valid build fail whenever
  Cargo feature unification pulled in both. `rtc_crypto::default_provider()` still prefers `ring`
  when both are enabled, so default behaviour is unchanged.
- DTLS, SRTP, STUN, ICE, TURN, and the top-level `rtc` crate perform all cryptography through the
  configured provider. Protocol composition is unchanged and stays in its own crate: the TLS 1.2
  PRF in DTLS, SRTP key derivation and packet layout in SRTP, STUN integrity framing in STUN.
  Default algorithm selection and wire behaviour are unchanged.
- `rtc_dtls::State::export_keying_material` is now an inherent method returning `SecretVec`, and
  `rtc_srtp::Config::set_session_keys_from_keying_material` consumes the exported bytes. The
  top-level crate performs the handoff, so `rtc-srtp` and `rtc-dtls` remain independent of each
  other. `rtc_srtp::config::LABEL_EXTRACTOR_DTLS_SRTP` is now public for standalone callers.
- `rtc_stun::MessageIntegrity` changed from a public tuple struct to named fields and now holds
  its provider, because `Setter::add_to` and `check` have no parameter through which to receive
  one. Its key is stored as a `SecretVec`.
- **`MediaEngine::register_default_codecs` no longer registers `video/ulpfec`**
  ([#837](https://github.com/webrtc-rs/webrtc/issues/837)). The receive path does not recover
  media from ULPFEC packets, so offering the codec invited peers to send repair packets that
  could not be used. Applications that want it can still register it explicitly with
  `MIME_TYPE_ULP_FEC`, which remains public. **This changes the default offer's SDP**: payload
  type 116 is no longer present. ULPFEC will return to the defaults once receive-side recovery
  is implemented.
- Upgrade `nix` to the newer version that allow compile `ohos` targets.
- Upgrade dependencies to their current major lines
  ([#330](https://github.com/webrtc-rs/rtc/issues/330)): `aes` 0.9, `ctr` 0.10, `ccm` 0.6,
  `hmac` 0.13, `sha1` and `md-5` 0.11 in `rtc-crypto`; `x509-parser` 0.18, `der-parser` 10 and
  `pem` 4 in `rtc-dtls` and `rtc`; `bitflags` 2 in `rtc-shared`. None of them appears in a
  public API. A downstream graph no longer builds a second RustCrypto stack, `pem`, `bitflags`,
  `thiserror` 1 or `rand_core` 0.6 because of rtc. SRTP AES-CM/HMAC-SHA1 protect and unprotect
  run 35-49% faster on Apple silicon.
- `add_transceiver_from_kind` with a sending direction and no `send_encodings` returns
  `ErrPeerConnAddTransceiverFromKindNoSendEncodings`, and no longer `ErrInvalidDirection`
  ([#445](https://github.com/webrtc-rs/rtc/issues/445)).
- `MediaEngine::register_codec` rejects a codec with a clock rate of `0` with the new
  `Error::ErrCodecClockRateUnspecified`. The clock rate is part of a codec's identity, and with
  matching now strict such a codec could never match a real offer.

### Deprecated

- `SettingEngine::set_ice_credentials`: use `SettingEngineBuilder::with_ice_credentials`.

### Removed

These are deliberate pre-1.0 API removals, not behaviour changes. An entry names the replacement if there is
one. `docs/crypto-provider-migration.md` has before/after examples for the crypto API.

- **BREAKING:** The Cargo features `turn-tls` and `turn-tls-test-support` of rtc, and `tls` and `tls-test-support` of
  rtc-turn. TURN over TLS is always there. Remove them from `features`.
- **BREAKING:** The Cargo feature `test-support` of rtc-crypto, with the module `conformance` it opened. To test your
  own provider, copy `rtc-crypto/tests/support/conformance.rs` into your tests.
- **BREAKING:** The Cargo feature `bench` of rtc-sctp, with the module `fuzzing` it opened. There is a benchmark now,
  `cargo bench --package rtc-sctp`.
- **BREAKING:** The Cargo features `ifaces`, `marshal` and `replay` of rtc-shared, whose modules are always there
  now, and `metrics` of rtc-turn and `bench` of rtc-stun, which did nothing.
- **BREAKING:** The modules `rand` and `stats` of rtc-ice. `CandidatePairStats` and `CandidateStats` stay at the root
  of the crate. The methods and types for SPED are hidden from the docs, and the stability policy does not cover them.
- **BREAKING:** 286 variants of `shared::error::Error` that nothing in rtc or webrtc used, such as
  `ErrVnetDisabled` and `ErrListenerUnset`.
- **BREAKING:** The module `uri` of rtc-stun, which nothing used. `ice::url::Url` parses `stun:` and `turn:` URLs.
- **BREAKING:** types that nothing used: `RTCSdpSemantics`, `ICEGatherPolicy` (an alias of
  `RTCIceTransportPolicy`), `MediaTrackSupportConstraints`, `RepairedStreamId`, and
  `Error::ErrNatRequriesMapping` of `rtc-shared`.
- **BREAKING:** `Timeout`, `DataChannel`, `Candidates` and `ReplayProtection` of `setting_engine`, which are
  private now. No method took or returned one. Use the methods of `SettingEngineBuilder`.
- **BREAKING:** `ERROR_REASONS` of `rtc-stun`. Use the new `ErrorCode::reason`.
- **BREAKING:** `OID_ED25519` and `OID_ECDSA` of `rtc-dtls`, which are private now.
- **BREAKING:** the parts that the interceptors of `rtc-interceptor` are made of are private now. Use the
  interceptors and their builders, and `Gcc` or an own `BandwidthEstimator`. There is no other
  replacement for:
  - FlexFEC: `BitArray`, `ProtectionCoverage`, `FlexFec03Encoder`, `FlexFec03Decoder`,
    `FlexFecParseError`, `MAX_MEDIA_PACKETS` and `MAX_FEC_PACKETS`.
  - Congestion control: `ArrivalGroup`, `ArrivalGroupAccumulator`, `InterGroupDelay`, `Kalman`,
    `LossController`, `OveruseDetector`, `Usage`, `RateCalculator`, `RateController`,
    `RateControlState`, `SlopeEstimator`, `DelayTrend`, `AdaptiveThreshold`, and the `GCC_` constants
    except `GCC_INITIAL_BITRATE`, `GCC_MIN_BITRATE` and `GCC_MAX_BITRATE`.
  - Feedback: `CcFeedbackRecorder`, `History`, `Report`, `Acknowledgement`, `convert_ccfb` and
    `convert_twcc`.
  - Pacer: `Pacer`, `PACER_MIN_BURST_BITS`, `PacerInterceptor::pacer` and `pacer_mut`. An interceptor
    sets the rate with `Attribute::TargetBitrateChanged`.
  - Jitter buffer: `JitterBuffer`, `JitterBufferStats`, `JitterBufferState` and `Rejected`.
- **BREAKING:** `RTCTrackEvent::OnError` and `OnClosing`, which were never raised.
- **BREAKING:** `RTCOutboundRtpStreamStats::total_encoded_bytes_target`, which W3C webrtc-stats does
  not have any more. There is no replacement: it was always 0.
- **BREAKING:** `SignatureHashAlgorithm`, `HashAlgorithm` and `SignatureAlgorithm` of `rtc-dtls`. Use
  `SignatureSchemeId`.
- **BREAKING:** `Slot::Custom`, `Slot::slot`, and the conversions between `Slot` and `usize`.
- **BREAKING:** `rtc_dtls::config::RustlsVerifierAdapter`,
  `ConfigBuilder::with_rustls_verifier_adapter` and `gen_self_signed_root_cert`. Chains are checked
  with the provider given to `ConfigBuilder::with_crypto_provider`, against `with_roots_cas` and
  `with_client_cas`.
- Removed the partial `openssl` and `vendored-openssl` Cargo features from `rtc-srtp` and `rtc`; SRTP cryptography now uses the selected `rtc-crypto` provider for every protection profile. They selected only an alternate AES-CTR path and never implemented the full provider contract. An OpenSSL backend can return as a complete downstream `RTCCryptoProvider`.
- Removed `rtc_shared::crypto::KeyingMaterialExporter`. `rtc-shared` performs no cryptography and
  no longer carries a crypto bridge.
- Removed `rtc_srtp::Config::extract_session_keys_from_dtls`; use
  `set_session_keys_from_keying_material` with material exported from the DTLS session.
- Removed the default-resolving `MessageIntegrity::{new_raw_integrity, new_short_term_integrity,
  new_long_term_integrity}` constructors and the derived `Default` impl. `Default` produced a
  credential with an empty key, which is never valid; use the `_with_provider` constructors.
- Removed `rtc_dtls::crypto::CustomSigner` and `CryptoPrivateKey::from_custom_signer`. Implement
  `rtc_crypto::SigningKey` and use `CryptoPrivateKey::from_signing_key`. This is a superset of the
  old capability: non-exportable HSM and KMS keys are supported, and `to_pkcs8_der()` returns
  `Ok(None)` for them instead of fabricating key bytes.
- Removed `CryptoPrivateKey::from_key_pair`, its `TryFrom<&rcgen::KeyPair>` impl, and the
  `serialized_der` field.
- Removed `RTCCertificate::from_key_pair` and `from_key_pair_with_provider`; use
  `RTCCertificate::generate` or `generate_from_signing_key`.
- Removed the `Sec1`, `P256`, `RcGen`, `AesGcm`, and `Aes` variants from `rtc_shared::Error`,
  along with the `sec1`, `p256`, `rcgen`, `aes`, and `aes-gcm` dependencies of `rtc-shared`. These
  put crypto-crate types in the public API of every crate in the workspace and pinned their major
  versions there. Crypto failures now cross crate boundaries as `Error::Crypto(String)`.
- Removed `RTCCrypto::hmac` and `RTCCrypto::verify_hmac`. They are exactly
  `new_hmac(..)?.sign(..)` and `new_hmac(..)?.verify(..)`, and retaining them preserved a path
  that re-derives the HMAC key schedule on every call.
- Removed the four duplicated `compile_error!` backend guards and the four
  `extern crate aws_lc_rs as ring;` aliases.

### Fixed

- An SCTP endpoint that started an association answers an INIT the peer sends at the same time (RFC 9260
  section 5.2.1), as libwebrtc does from both DTLS roles. Without a `ServerConfig`, as for the DTLS client of a
  WebRTC connection, that INIT was dropped, so losing our own INIT cost a T1-init (1 s); with one, it started a
  second association. An INIT for an established or closing association is discarded, as restart is not
  supported; in SHUTDOWN-ACK-SENT the SHUTDOWN ACK is sent again (section 9.2). An INIT that fails its checks is
  not routed to an existing association.
- The DTLS client starts its SCTP association before it handles the first SCTP packet, not only on
  `DTLSHandshakeComplete`. With DTLS 1.2, in a full handshake, a peer's INIT right behind its last handshake
  flight (libwebrtc sends one from either role) was refused when the driver read both before polling events,
  so setup rested on the client's own INIT alone.
- When a codec matches several locally registered ones of the same format family — whose fmtp
  lines are mutually compatible, as parameters missing on either side count as matching (e.g.
  opus `minptime=10` and `minptime=10;useinbandfec=1`, or `telephone-event/8000` with and without
  a DTMF range) — it lands on the registered entry whose fmtp line is identical, not on the first
  compatible one. Previously all variants of one family collapsed onto that first entry, so a
  receiver's negotiated codecs could describe one payload type twice.
- An answer no longer gives each offered variant the payload type of a fmtp-compatible sibling:
  with two variants of one codec family listed in another order than the local ones, matching
  stopped at the first compatible entry, so the answer described a payload type with format
  parameters the offer did not associate with it, and a codec preference took the payload type of
  a registered entry that describes a different format. Within each matching tier, a codec whose
  fmtp line is identical to the preference's is now preferred, and answering and offering keep
  each payload type meaning what this side's last local description of the section said it does
  — the remote's section describes payload types with the remote's own fmtp lines, which need
  not be what this side used. A local offer that is rolled back does not count. An answer's fmtp
  may still legitimately differ from the offer's —
  for opus it describes the answerer's own receive capabilities — so the identical line is only
  preferred when there is one.
- A full controlled ICE agent follows the nomination of any pair while its selected pair is silent. When the
  address of a browser changed, it stayed on the dead pair until the connection failed.
- A data channel goes on at once when a slow reader catches up. The receive window was full and the peer was not
  told that it had opened again, so nothing arrived for up to a minute, until the next probe of the peer.
- `restart_ice` leads to `OnNegotiationNeededEvent`, as W3C webrtc-pc specifies, so an application that makes its
  offers on that event restarts ICE. A restart whose offer is rolled back or not used is still due: the event
  comes again, and `create_offer` no longer forgets the restart.
- A transceiver made for a `recvonly` section of a remote offer is `recvonly`, as RFC 9429 section
  5.10 says, and no longer `sendonly`. Media that the offerer added to the section later was never
  received. Without a track to send, such an offer is now answered `inactive` instead of `sendonly`.
- A full controlled ICE agent follows a nomination of a pair with a higher priority than its selected one, as RFC 8445
  section 8.1.1 says ([#494](https://github.com/webrtc-rs/rtc/issues/494)). It answered the nomination but stayed on its
  pair. A nomination that arrives before its own check of the pair has succeeded is answered at once, and applies when
  that check succeeds. It was forgotten. `nominated` in the stats is true for every pair with an accepted nomination.
- A peer-reflexive remote candidate has the priority that the check of the peer says, as RFC 8445 section 7.3.1.3
  specifies, and no longer one of its own. A relayed address that was not signaled yet looked better than a
  server-reflexive one.
- `SampleBuilder` no longer puts the start of an H.264 NAL unit whose end is missing into the next sample
  ([#371](https://github.com/webrtc-rs/rtc/issues/371)). With `with_complete_samples`, a sample of H.264,
  H.265 or AV1 with such a unit is dropped.
- `SampleBuilder::pop` goes on to the next sample if it drops one that can't be depacketized. It returned `None`
  although later samples were complete.
- A TCP candidate with an mDNS name is no longer signaled as `udp`, which made Chrome reject the whole
  description ([webrtc#1038](https://github.com/webrtc-rs/webrtc/issues/1038)).
- With `MulticastDnsMode::QueryAndGather`, an active TCP candidate no longer reveals the address
  that mDNS hides in the UDP candidate
  ([webrtc#1038](https://github.com/webrtc-rs/webrtc/issues/1038)).
- When a media section is used again for another track, the old remote stream is unbound from the
  interceptors. The receiver kept sending NACKs and receiver reports for it as long as the connection
  lasted. The stats of streams that are gone are deleted as well, as W3C webrtc-stats specifies.
  When a remote simulcast track drops a layer, the other layers go on without being found again.
  An RTX or FEC SSRC that a stream no longer has does not count towards its repair stats.
- `packets_sent`, `bytes_sent` and `header_bytes_sent` of `outbound-rtp` stats include retransmissions
  by RTX, as W3C webrtc-stats specifies.
- `audio/red` is offered and answered together with the codecs it wraps, by the payload types these
  have in the session ([#446](https://github.com/webrtc-rs/rtc/issues/446)). A track with
  `audio/red` was offered without Opus, which the remote side then rejected. RED whose codecs are not
  accepted is left out, and if the remote side declines RED, the sender keeps the primary codec.
- Codec matching takes the clock rate and channel count into account, per the W3C "codec dictionary
  match algorithm"; previously an answer accepted a clock rate that is not registered, e.g.
  `telephone-event/8000` with only `telephone-event/48000` registered, and with codec preferences it
  could describe a stereo payload type as mono. An unspecified channel count of an audio codec is 1.
  **Behavior change:** an audio codec registered with `channels: 0` now only matches a mono offer,
  so register multi-channel formats with their explicit count, e.g. Opus as `opus/48000/2` and RED
  as `red/48000/2`. The codecs of `send_encodings` and `set_codec_preferences` have to match in the
  same way, or `ErrRTPTransceiverCodecUnsupported` is returned.
- An inbound compound RTCP packet reaches every track it is about
  ([#466](https://github.com/webrtc-rs/rtc/issues/466)). It was routed by the first SSRC of its
  first packet only, so in `[SR(video), SR(audio), SDES]` the audio track never saw its sender
  report, and the video track was given the audio one. Each track now gets one message with its
  packets in arrival order; a packet about several tracks goes to each, one about no stream
  in particular goes with the first track of its compound, and one about unknown streams only is
  dropped alone.
- `IceCandidateFilters::includes_loopback` tells the socket owner about
  `SettingEngineBuilder::with_include_loopback_candidate`. Nothing read that setting
  ([webrtc#1040](https://github.com/webrtc-rs/webrtc/issues/1040)).
- `HevcPayloader` skips a NAL unit that is shorter than its two-byte header. It panicked.
- `MediaStreamTrack::apply_constraints(None)` removes the constraints, as documented. It did nothing.
- `jitter` in the statistics is in seconds. It was in units of the RTP timestamp.
- `packets_received` of `remote-inbound-rtp` is the number of packets. It was the highest sequence
  number.
- `round_trip_time` of `remote-inbound-rtp` is measured with the sender reports (RFC 3550 §6.4.1). It
  was always 0.
- The statistics use the report blocks in sender reports too. A peer that sends media itself puts them
  there, and its reports about our streams were ignored.
- `remote_timestamp` of `remote-outbound-rtp` is the time in the sender report. It was the time when
  the report arrived.
- The times of the last packets are right in the JSON of the statistics. It had the current time.
- The statistics name the codec of a sender by the payload type it sends. A sender had none if its
  encoding named no codec, or named it without all format parameters.
- `priority` of an ICE candidate in the statistics is the whole number. It was only the high 16 bits.
- A sender whose encoding names no codec answers NACKs, sends sender reports, and takes part in
  congestion control and FlexFEC. The interceptors did not know its stream.
- A sender takes over `active`, `max_bitrate`, `max_framerate` and `scale_resolution_down_by` from the
  encodings of its track. They were lost.
- A remote that reports a loss of -1 no longer appears with 16,777,215 lost packets in the statistics.
- `ReceiverReportInterceptor` reports at most 8,388,607 lost packets, the most that fits. A stream that
  lost more reported a negative number.
- The alert of a DTLS handshake that times out is sent at once, not with the next packet.
- A DTLS 1.2 client no longer ends the handshake when the answer to its first ClientHello arrives in
  pieces or out of order, from a server that does not ask for a cookie.
- DTLS accepts a ClientHello with a session ID, which a client sends to resume a session, and a Hello
  without extensions (RFC 5246 §7.4.1.2). Such a client could not connect.
- DTLS answers a Hello that cannot be decoded with a `decode_error` alert. It ignored a malformed
  extension, and left the peer to time out over other errors.
- DTLS handshake datagrams stay within the MTU set with `ConfigBuilder::with_mtu`. A long certificate
  chain gave datagrams 25 bytes over it.
- The DTLS client compares the server's Finished in constant time.
- `NackGeneratorInterceptor` no longer requests a packet that RTX has already recovered, nor lost
  RTX and FEC packets (RFC 4588 §6.3; [#436](https://github.com/webrtc-rs/rtc/issues/436)). A very
  old packet no longer hides the loss of a newer one.
- `JitterBufferInterceptor` puts a packet recovered by RTX in its place. It released the packet out of
  order.
- FlexFEC rebuilds a packet with the right payload when `TwccSenderInterceptor` numbers the packets
  after they are protected ([#438](https://github.com/webrtc-rs/rtc/issues/438)). If the number is
  negotiated for sending, `FlexFec03SendInterceptor` adds its extension with zeros, which are
  overwritten later. Any other interceptor that adds an extension belongs on the application side of
  `Slot::FecEncoder`. Repair packets cover the header extensions that are written as a packet is sent as zero, and
  `FlexFec03ReceiveInterceptor` takes them as zero, as libwebrtc does.
- `TwccReceiverInterceptor`, `Rfc8888Interceptor` and `ReceiverReportInterceptor` report FlexFEC repair
  packets as received, and no longer report packets as received that were lost and rebuilt by FEC
  ([#437](https://github.com/webrtc-rs/rtc/issues/437)). Their slots are now before
  `Slot::FecDecoder`.
- An empty RTCP packet that carries an attribute from one interceptor to another towards the wire is
  dropped, as documented. It led to an error in SRTP.
- `PacerInterceptor` no longer queues audio behind video. Audio leaves at once and counts against the
  budget ([#440](https://github.com/webrtc-rs/rtc/issues/440)). The deadline it gives for a packet is
  no longer rounded to an instant just before the packet can leave.
- `Gcc` no longer lowers its target to the minimum on a path with random loss below 10 %
  ([#439](https://github.com/webrtc-rs/rtc/issues/439)). `LossController` judges the loss of at
  least a second and 20 packets, where it judged that of each report. Loss without a growing delay
  therefore lowers the target about a second later than before.
- The `a=extmap` lines of a media section are in the order of their ids, instead of one that
  changed from run to run and from section to section.
- Rolling back a remote offer no longer changes the ids of the transceivers added after those the
  offer created. `RTCPeerConnection::get_senders` and `get_receivers` no longer list transceivers
  that a rejected section or a rollback removed.
- `Av1Payloader` returns an error instead of panicking when an OBU says it is longer than the data.
- `SampleBuilder` no longer gives a sample a duration of 0 where the RTP sequence numbers wrap.
- An ICE restart also replaces credentials set with `SettingEngineBuilder::with_ice_credentials`
  (RFC 8445 §9). It kept them, so the peer could not see the restart. The `ice_restart` option has no
  effect on an initial offer (RFC 9429 §5.2.3.1).
- **Offers as endpoints other than browsers make them.**
  - A session-level `a=fingerprint` that differs from the media-level one is no longer a conflict:
    it is only for the sections without their own (RFC 8122 §5; [webrtc#994](https://github.com/webrtc-rs/webrtc/issues/994)).
  - An offer with `a=setup:active` is answered `passive`, and one with `passive` is answered
    `active`, also over `with_answering_dtls_role` (RFC 4145 §4.1; [webrtc#995](https://github.com/webrtc-rs/webrtc/issues/995)).
  - `RTCRtpSender::write_rtp` drops packets, without an error, while the negotiated direction does
    not let this side send, or the track is not negotiated yet (RFC 9429 §5.11; [webrtc#996](https://github.com/webrtc-rs/webrtc/issues/996)).
  - A section offered with another media type than before is rejected as the type offered, instead
    of being answered with the old one (RFC 3264 §6.1; [webrtc#997](https://github.com/webrtc-rs/webrtc/issues/997)).
  - A section without a direction has that of the session, or else is `sendrecv`, and one of an
    unknown media type is rejected. Both were left out of the answer (RFC 3264 §6; [webrtc#998](https://github.com/webrtc-rs/webrtc/issues/998)).
  - A stream whose SSRC is not signaled is received also if the application has tracks that are not
    negotiated yet, and one without `a=msid` gets a track id and a default stream id
    (RFC 8834 §4.8, RFC 8830 §3.1; [webrtc#999](https://github.com/webrtc-rs/webrtc/issues/999)).
  - A data channel section with port 0 is rejected, and rejected sections have no candidates
    (RFC 3264 §8.2; [webrtc#1000](https://github.com/webrtc-rs/webrtc/issues/1000)).
  - Of an offer without a BUNDLE group the first section that can be accepted is, and the others
    are rejected. Their ICE credentials and fingerprints no longer make the offer fail
    (RFC 8122 §5; [webrtc#994](https://github.com/webrtc-rs/webrtc/issues/994), [webrtc#1000](https://github.com/webrtc-rs/webrtc/issues/1000)).
  - The ICE credentials of a section go before those of the session (RFC 8839 §5.4), and in a BUNDLE
    group those of the tagged section count, which can differ from the others (RFC 9143 §7.1.3).
    A group without a section that can be tagged is none, and its `a=bundle-only` sections are
    rejected (RFC 9143 §7.3.1).
  - A remote description that is refused leaves the signaling state, the transceivers and the media
    as they were (RFC 9429 §5.10; [webrtc#1001](https://github.com/webrtc-rs/webrtc/issues/1001)).
- Codec preferences reach the SDP as the application gave them and stay in effect
  ([#328](https://github.com/webrtc-rs/rtc/issues/328)). Format parameters such as `sprop-stereo=1`
  and the RTCP feedback were replaced with the media engine's, and every remote description replaced
  the preferences. Now only `set_codec_preferences` changes them (W3C webrtc-pc). An answer has
  those of them that were offered, with the offer's payload types, and rejects a section that offers
  none, which includes another H.264 packetization mode or profile (RFC 9429 section 5.3.1, RFC 6184
  section 8.2.2). Every later offer has all of them again, also those an answer left out (RFC 9429
  section 5.2.2), and codecs that were not negotiated so far can be preferred. An answer does not
  raise the level of H.264 or H.265 beyond what the offer allows (RFC 6184 section 8.2.2, RFC 7798
  section 7.2.2), and an offer moves a codec to another payload type where a different section
  describes that one differently (RFC 9143 section 9.1.1, RFC 8859 section 4.7). An answer keeps the
  offer's payload types, so sections that share one agree on a description there, with the lowest
  limits any of their preferences has.
- Each media section keeps the payload types that the remote side has for it, also without codec
  preferences ([#328](https://github.com/webrtc-rs/rtc/issues/328)). Every section had those of the
  first one with that codec, so an answer to a section with others was wrong and media was sent with
  a payload type the remote side had not offered there (RFC 9429 section 5.11). A section can also
  have codecs that the first one does not, and one that offers no supported codec is rejected (RFC
  9429 section 5.3.1), where `create_answer` failed with `ErrSenderWithNoCodecs` or the answer had
  codecs that were not offered. A rollback brings the payload types before the offer back.
- Retransmissions and FEC have the right payload type after a renegotiation changes it. Interceptors
  kept the first one. `Interceptor::bind_local_stream` is now called again in that case, and the
  sequence numbers of the RTX and FEC streams go on.
- RTCP feedback follows a renegotiation that only changes feedback
  ([#328](https://github.com/webrtc-rs/rtc/issues/328)). NACKs and retransmissions went on after
  NACK was no longer negotiated, against RFC 4585 section 4.2, and did not start if it was added.
  `Interceptor::bind_local_stream` and `bind_remote_stream` are called again for a stream whenever
  its `StreamInfo` changes.
- A remote media section whose `a=msid` has no track id gets a receiver track
  ([#339](https://github.com/webrtc-rs/rtc/issues/339)). RFC 8830 makes the appdata optional and
  RFC 9429 section 5.2.1 has senders omit it, but such sections had no track and their media was
  dropped. The receiver now assigns the track id (RFC 8830 section 3) and keeps the one already
  associated with the section across renegotiation, including when a later description drops the
  appdata. Several media sections without `a=ssrc` lines no longer fail
  `set_remote_description`: their streams are identified by the MID header extension (RFC 9143
  section 9.2), and an RTX or FEC packet does not claim a section. When the sender of such a
  section moves to another SSRC, that one takes over the track, and `OnOpen` fires again for the
  track with the new SSRC. Late packets of the old SSRC do not take the track back. A stream with
  a MID that no section has is discarded, also when there is only one section. Reapplying such a
  description does not open the track again, nor does moving a track to another stream, and a
  section's tracks no longer depend on whether its `a=msid` and `a=ssrc-group` lines come before
  or after its `a=ssrc` lines. The `trackIdentifier` of inbound statistics follows a track whose
  id changes.
- GCC's overuse detector compares the delay trend scaled by the number of readings so far (at most
  60) with its threshold, and skips the first reading, as Pion's `adaptive_threshold.go` does
  (libwebrtc's "modified trend" is similar). Before, the raw per-group gradient (a fraction of a
  millisecond on a slowly growing queue) was compared with a 12.5 ms threshold, so queues grew for
  seconds before any backoff. GCC's rate controller also stops an increase that would cross 1.5x
  the received rate at that bound, as the multiplicative branch of Pion's `rate_controller.go`
  does; a target already above it keeps growing, so app-limited senders can still climb, and an
  increase never lowers the target (Pion's additive branch can).
- `SettingEngineBuilder::with_nat_1to1_ips` takes effect again
  ([webrtc#985](https://github.com/webrtc-rs/webrtc/issues/985)). The IPs were stored but never
  used, so host candidates kept their private addresses. With `RTCIceCandidateType::Host`, a host
  candidate is advertised at the external IP mapped to its local one; with
  `RTCIceCandidateType::Srflx`, a UDP host candidate is followed by a server reflexive candidate
  at the external IP, related to the host. A local IP without a mapping keeps its address. Each
  entry is `external` or `external/local`, as in v0.17. An invalid mapping, a host mapping with
  `MulticastDnsMode::QueryAndGather`, or a mapping whose candidate type is disabled fails
  peer connection construction. With ICE candidate types limited to srflx, the host still serves as
  the base of the mapped candidate without being advertised.
- `RTCRtpSender::replace_track` refuses a track whose RIDs differ from the sender's, or that sets
  an SSRC, RTX or FEC SSRC other than the sender's, with `ErrRTPSenderNewTrackHasIncorrectEnvelope`
  ([webrtc#1006](https://github.com/webrtc-rs/webrtc/issues/1006)). Such a track used to be
  accepted and then sent on RTP streams that were never negotiated or bound to the interceptors.
  An SSRC the replacement leaves unset takes the sender's, including the RTX and FEC SSRCs the
  sender minted, so the interceptors and statistics keep following the repair streams.
  A replacement also keeps the sender's associated media streams and `a=msid`, as in browsers, so
  a renegotiation after it no longer presents the remote with a second track on the same RTP
  streams. A sender always has a track: to stop sending, as W3C `replaceTrack(null)` does, use
  `RTCPeerConnection::remove_track`.
- `RTCTrackEvent::OnClose`, now called `OnEnded`, is emitted
  ([#382](https://github.com/webrtc-rs/rtc/issues/382)). A remote track that opened ends once its
  transceiver stops, through `RTCRtpTransceiver::stop`, a session description that rejects its
  media section, or `close()` (W3C webrtc-pc, "stop sending and receiving"). Before, `OnOpen` was
  the only track event rtc raised.

- Stopping a negotiated RTP transceiver now requests renegotiation. Subsequent offers
  reject its media section with port zero and remove its MID from BUNDLE. Answers retain
  rejected sections in place, and applying the final rejection retires the transceiver
  without renumbering other handles ([#386](https://github.com/webrtc-rs/rtc/issues/386)).

- Reliable SCTP DATA now keeps retrying after five consecutive timeouts by default
  ([#402](https://github.com/webrtc-rs/rtc/issues/402)). An explicit T3 retry limit closes the
  association with a timeout when exhausted. Per-stream partial reliability still applies.
- A controlling agent facing an ICE-lite peer keeps nominating its selected pair, so the lite
  peer follows it to a new address ([#410](https://github.com/webrtc-rs/rtc/issues/410)). A lite
  agent learns its peer's address only from nominations, and the controlling agent sent
  USE-CANDIDATE only until a pair was selected. After a NAT rebinding or a change of network, the
  lite peer kept sending to the old address until it failed the connection. Toward a lite remote,
  every check of the selected pair, keepalives included, now carries USE-CANDIDATE, as libwebrtc
  does. This repeats the nomination of the same pair, so RFC 8445 Section 8.1.1 is kept. Nothing
  changes toward a full remote or on a controlled agent. `Agent::set_remote_lite` tells the agent
  its remote is lite, and `RTCPeerConnection` sets it from `a=ice-lite`.
  `IceTransport::get_remote_parameters` now reports `ice_lite` instead of always `false`.
- The `rtc-turn` client handles Allocate error and success responses as
  [RFC 8489 §9.2.5](https://www.rfc-editor.org/rfc/rfc8489#section-9.2.5) and
  [RFC 8656 §7.2](https://www.rfc-editor.org/rfc/rfc8656#section-7.2) specify:
  - An authenticated Allocate rejected with 438 (Stale Nonce) is sent again with the new nonce, up
    to three times as a Refresh or CreatePermission is, instead of failing the allocation.
  - An anonymous Allocate that the server grants without authentication is reported with
    `Event::AllocateResponse`, where it was `AllocateError(ErrAttributeNotFound)`. That
    allocation's CreatePermission, ChannelBind and Refresh carry no credentials, and
    `Client::update_credentials` leaves it that way.
  - Only a 401 makes the client retry an anonymous Allocate with credentials. Any other error,
    even one carrying a NONCE and REALM, is reported as `AllocateError`.
- `rtc-stun` decodes ERROR-CODE as [RFC 8489 §14.8](https://www.rfc-editor.org/rfc/rfc8489#section-14.8)
  specifies. The Reserved bits above the three Class bits are ignored, where a set bit used to
  change the code (a 401 could read as 1201). A Class outside 3 to 6 or a Number above 99 is no
  STUN error code, and `ErrorCodeAttribute::get_from` now returns the new
  `Error::ErrStunErrorCodeOutOfRange { class, number }` for it instead of a code outside 300 to
  699.
- RTCP source descriptions with a MID, RtpStreamId or RepairedRtpStreamId item are parsed, and items
  of unknown type are skipped ([#381](https://github.com/webrtc-rs/rtc/issues/381)). They failed with
  `PacketTooShort`, which dropped the whole compound packet, including its sender report.
- `rtc-sctp` caps unused congestion avoidance credit at one window. This prevents
  `partial_bytes_acked` from overflowing on long-lived connections. Credit resets
  on T3 expiry or when all transmitted DATA is acknowledged or abandoned, even
  if unsent DATA remains queued. Each congestion avoidance increment excludes
  the SCTP common header and is limited to one maximum DATA chunk.
- A stats report's candidate pairs now name candidates in the same report. `local_candidate_id`
  and `remote_candidate_id` were the bare ICE candidate ids, while the candidate stats are keyed
  `RTCLocalIceCandidate_{id}` and `RTCRemoteIceCandidate_{id}`, so no pair could be joined to its
  candidates. Remote candidates that arrive in the remote description, and a peer-reflexive remote
  candidate of the selected pair, are now reported as remote candidates too; before, only those
  passed to `add_remote_candidate` were. A peer-reflexive remote candidate reports no address
  until the application supplies a candidate with that address, as W3C webrtc-stats requires.
- A stats report has a candidate-pair entry for every pair the ICE agent holds, with its state,
  nomination, connectivity checks and round-trip times; before, only the selected pair had one.
  An ICE restart now deletes the previous generation as W3C webrtc-stats specifies: every pair
  but the current one at once, the current pair once a pair of the new generation is selected, and
  each candidate once no remaining pair uses it. Local candidates kept across the restart report
  the new username fragment.
- **Local relay candidates report their relay protocol, and local srflx and relay candidates
  their server URL**
  ([webrtc#1005](https://github.com/webrtc-rs/webrtc/issues/1005),
  [webrtc#848](https://github.com/webrtc-rs/webrtc/issues/848)). A relay candidate's
  `relay_protocol` follows its server URL (`Udp`, `Tcp` or `Tls`; `Unspecified` for `turns:` over
  UDP) in its candidate stats, on the `OnIceCandidateEvent` candidate and in
  `ice_transport().get_local_candidates()` and the selected pair, instead of always being
  `Unspecified`. A local srflx or relay candidate added with `RTCIceCandidateInit::url` now
  carries that URL in `RTCIceCandidate::url` on the same paths, where it was always `None`; its
  stats already did. Other candidate types report no URL, and a host candidate added with a URL
  now reports none on `OnIceCandidateEvent` either, as W3C specifies.
- Congestion control no longer counts packets of a stream without transport-wide CC as lost
  ([#378](https://github.com/webrtc-rs/rtc/issues/378)). With video on TWCC and audio without it,
  as `livekit-server` answers, every audio packet sent between two acknowledged video packets was
  reported to the estimator as lost, so GCC saw 45–65% loss on a clean path and held the target at
  its floor. A packet is now reported as lost only once feedback able to acknowledge it has
  acknowledged a later packet: TWCC feedback for a packet carrying a transport-wide sequence
  number, RFC 8888 feedback for a packet of a stream it reports on. RFC 8888 feedback split
  across several packets now resolves each stream's packets when that stream's report arrives,
  instead of losing them to a report on another stream. A report can therefore carry a packet
  that left before one an earlier report carried; the order holds within one report.
- Answer directions follow RFC 9429 (JSEP) section 5.3.1: The answer's per-media-section direction
  is the transceiver's local preference intersected with the reverse of the offered direction,
  instead of the preference written verbatim. A `sendonly` offer (a hold) is now answered
  `recvonly`, and an `inactive` offer is answered `inactive`, instead of echoing the local
  preference. The "check if negotiation is needed" step for answers uses the same logic, so a
  held call no longer triggers an endless renegotiation loop.
- An `inactive` offer no longer stops the transceiver. Inactive only pauses media flow, so a held
  call can be taken off hold; previously the transceiver was stopped irreversibly and could never
  send again. A remote offer that rejects the m= section (port 0), which is how a peer stops its
  transceiver, stops it here instead, as the W3C `setRemoteDescription` steps require.
  `RTCRtpTransceiver` gains a `stopped()` accessor, the `stopped` property of RFC 9429
  section 4.2.2.
- Applying a remote offer no longer rewrites the transceiver's local preference (the W3C
  `[[Direction]]` slot). The rewrites existed to steer answer generation, which wrote the
  preference verbatim; with answers following RFC 9429 section 5.3.1, the preference is preserved
  and un-holding works without recreating the session.
- During fast recovery, `rtc-sctp` counts new gap reports even when the cumulative
  acknowledgment stalls. It no longer marks chunks beyond the highest reported TSN as
  lost. RACK and gap reports share one retry queue. The sender retries missing chunks
  before new DATA. Recovery covers the original flight. A loss of later DATA can
  start a new recovery when the old one ends. Expiring DATA can free space for a
  blocked retry on another stream. Recheck `poll_timeout` after each
  `poll_transmit`, including a call that returns `None`.
- An SCTP receiver SACKs every second DATA packet again within a burst read before one flush
  (RFC 9260 section 6.2). Since [#124](https://github.com/webrtc-rs/rtc/pull/124) a burst got one
  SACK, which held a browser upload over a 30 ms round trip to 0.20 MB/s (6.8 MB/s now).
- A data channel delivers the messages sent right before `close()`. A `send()` is queued until the
  next `poll_write`, but `close()` queued the DCEP close at once, ahead of it, so the SCTP stream
  was reset first and the messages were dropped after `send()` had returned `Ok`. `close()` now
  queues the pending messages in SCTP first, as the W3C closing procedure requires, and `send()`
  on a closing or closed channel returns `ErrDataChannelClosed` instead of being dropped.
- WebRTC data channels exclude DCEP messages and empty message padding from send buffer
  counts. A delayed acknowledgment can no longer reduce `outstanding_bytes` for a later
  message that is still queued.
- SCTP accepts an INIT or INIT ACK that carries a parameter it does not recognize. One whose
  type starts with the bits 00 or 01 ends the parameters read from the chunk, as RFC 9260
  section 3.2.1 says; the chunk itself is still processed. It was rejected whole, which dropped
  the INIT on the wire and refused a remote description whose `a=sctp-init` carried one.
- SCTP counts new gap acknowledgments toward congestion window growth even if the
  cumulative acknowledgment stalls. During slow start, batched SACKs can share
  a full flight's utilization while queued DATA and receive credit allow a refill.
  Unsent retries and receive-limited backlogs no longer trigger growth on their own.
  A late SACK uses the retry that was waiting before the acknowledgment.
- SCTP takes the peer's parameters from an INIT and from an INIT ACK the same way. An INIT that
  announces partial reliability with the Forward-TSN-Supported parameter alone (RFC 3758) now
  enables it, as an INIT ACK already did; an INIT enabled it only when FORWARD-TSN was listed in
  Supported Extensions. An INIT ACK that arrives for other ports is now ignored before anything is
  taken from it; it used to replace the peer's verification tag, TSN and stream limits first.
- When ICE pair selection starts DTLS, the client makes ClientHello available to
  `poll_write` immediately. Pending ICE responses go first so the peer can select
  its pair, including when in-band SPED falls back to direct DTLS. This works
  even if the driver polls writes before events. An applied ICE restart discards
  pending Binding messages with the previous credentials.
- DTLS verifies an ECDSA signature on the curve of the peer certificate's key, whichever hash the
  signature algorithm names. A TLS 1.2 ECDSA signature algorithm names only the hash (RFC 5246
  section 7.4.1.4.1), but the curve was inferred from it, with a key-length exception only for
  P-384 with SHA-256, so a handshake with a P-256 certificate that signs with SHA-384 failed with
  `ErrKeySignatureMismatch`. The curve is now read from the certificate, as BoringSSL does, and a
  certificate on a curve other than P-256 or P-384 is rejected with
  `ErrKeySignatureVerifyUnimplemented`. `rtc_crypto::SignatureScheme` gains `EcdsaP256Sha384`,
  which the ring and aws-lc-rs providers verify.
- A data channel the peer opens on a stream id it has just closed is no longer taken for the old
  one ([#311](https://github.com/webrtc-rs/rtc/issues/311)). The old channel's close reaches the
  data channel handler only when events are polled, but the peer can reopen the id as soon as the
  stream reset response has left. When the next channel's DCEP OPEN was read before that, the old
  channel answered it and took its messages, or, if it had been closed locally, dropped it. Data
  on a reused stream id now waits until the old channel's close has been polled.
- A data channel closed before the SCTP association is up closes. It had no stream yet, and closing
  it only marked it closed: it never reported `OnClose`, it stayed in the peer connection, and the
  association coming up did not open it. An in-band channel, which the peer has not heard of, now
  closes at once. A negotiated channel, whose side the peer opens by itself, stays closing until the
  association is up, when its stream is reset without it opening, and closes when the peer answers;
  until now the peer's side of it stayed open. The SCTP handler now also drops what the data channel
  handler writes to a stream SCTP has removed before the data channel handler has heard of it, which
  could open the stream again and reset it once more.
- A negotiated data channel whose stream the peer's data reached first sends with its own settings.
  SCTP created the stream from that data, so the channel failed to open it ("there already exists a
  stream with identifier", logged as a warning) and sent on it ordered and fully reliable, whatever
  it asked for. That happened when both sides created the channel before negotiating, as W3C
  advises, and the SCTP server sent as its channel opened: the message reached the SCTP client with
  the end of the SCTP handshake, before the client opened its side. It also happened when the peer
  sent before this side created the channel. The channel now takes the stream over. User data on a
  stream no channel has, which W3C lets be dropped ("it may be silently dropped"), is dropped with a
  debug log, where the data channel handler failed with `Unknown PayloadProtocolIdentifier`, which
  the pipeline logged as a warning.
- `dataChannelsClosed` in the peer connection stats counts only data channels that were open, as
  W3C webrtc-stats defines it, so `dataChannelsOpened - dataChannelsClosed` is the number still
  open. A channel whose DCEP handshake timed out was counted, and so were channels closed before
  the association came up.
- An ICE-lite agent follows the controlling peer's latest nomination
  ([#348](https://github.com/webrtc-rs/rtc/issues/348)). It kept the first pair it selected, so when
  a browser, which keeps USE-CANDIDATE on its checks against a lite agent, moved to another pair, the
  lite agent went on sending to the old one and failed its consent checks about 30 s later. A
  nomination on a pair whose check back has not yet succeeded now selects it too, instead of only
  being answered by a check back (RFC 8445 section 7.3.2). Full agents are unchanged.
- A negotiated data channel that the peer closes as it opens closes on both sides. The stream reset
  reached this side before it had opened the stream and was answered without a reset of the outgoing
  direction (RFC 8831 section 6.7), so the peer's close waited for it for good, and this side then
  opened its channel on the reset stream and left it open. Every such reset, for a stream within the
  agreed ones, now resets the outgoing direction too and is reported as `Event::AssociationLost` for
  the stream, which `rtc-sctp` users can now get for a stream they have not opened. Against rtc
  0.21.1 and earlier, which reset the stream again in reply, that is one reset and one report more.
  A data channel that closes in the sweep that opens it, by a stream reset or by the peer closing
  the connection, no longer gets its `OnOpen` after its `OnClose`. On a stream reset the data
  channel handler also drops the writes it queued for the stream, which opened the stream again with
  no channel behind it.
- A data channel created after DTLS has come up, but before the SCTP association has, opens. It was
  opened at once on the association, which the SCTP client creates as DTLS comes up and the server
  on the peer's INIT. The association dropped an in-band channel's DATA_CHANNEL_OPEN as it was not
  established yet, and as the channel counted as opened, the association coming up did not open it
  again: it never opened on either side. A negotiated channel never reported `OnOpen`. The peer
  connection reports `Connected` in that time, so a channel created on that event could hit it. A
  channel is now opened at once only once the data channel handler has seen the association come up,
  and only on that association; before that, it is opened as the association comes up, as one
  created before negotiation, and only while that association is established: once SCTP has closed
  or removed it with DTLS still up, as after the peer's ABORT, a channel waits for the next one
  rather than being opened on it, where a negotiated channel reported open with nothing to carry
  it.
- A negotiated data channel created once the SCTP association is up reports `OnOpen`, to the next
  `poll_event`. W3C announces a channel open as soon as its data transport is ready, which for a
  negotiated channel is at once. It was opened without `OnOpen`, so an application that waits for
  it never sent on the channel. Such a channel now also counts in `dataChannelsOpened`, and its
  data channel stats appear as it opens and count its messages; they used to appear only as it
  closed, with no messages. An in-band channel created then gets its DCEP handshake deadline, so a
  lost DATA_CHANNEL_ACK no longer leaves it connecting for good.
- A data channel the application closes before it has polled the channel's `OnOpen` no longer reports
  it, only `OnClose`. W3C does not announce a channel open that is closing or closed.
- `create_data_channel` returns the new `Error::ErrDataChannelIdInUse` for a negotiated channel whose
  id another data channel has, as W3C requires. It accepted both, and the older one then got no more
  messages. The id is free again once the other channel has closed.
- Data channels get every stream id the association negotiated. With N streams the ids are 0 to
  N - 1, but the last id of each side's half was never handed out: with 4 streams, the DTLS server
  got only id 1, not 3. Running out of ids also returned an error from the whole connected
  procedure, so no channel waiting for it opened. As W3C has it, a channel that gets no id below the
  negotiated stream count, an out-of-band one too, now closes with `OnError` and `OnClose` and the
  others open; `create_data_channel` on a connected transport returns `ErrMaxDataChannelID` and
  keeps nothing, where the channel stayed behind.
- An SCTP association that closes is removed. `rtc_sctp::Association::close` now drains the
  association, so its endpoint and the peer connection forget it, as RFC 9260 has an endpoint do:
  on the peer's ABORT it "MUST remove the association from its record" (§9.1), and likewise on
  SHUTDOWN COMPLETE, an inbound error, a stream reset that never completes, or this side's own
  ABORT. Only a local `shutdown()` and an out-of-resource abort drained it before, so an
  association the peer aborted stayed for good, with what the peer connection kept for it, and
  a data channel created after that was opened on it. INIT or COOKIE ECHO retransmitted
  `max_t1_init_retrans` or `max_t1_cookie_retrans` times now closes the association too, as
  RFC 9260 §5.1 says the endpoint "MUST abort the initialization process", where it only
  reported `HandshakeFailed` and stayed in COOKIE-WAIT or COOKIE-ECHOED; so does SHUTDOWN or
  SHUTDOWN ACK retransmitted `max_t2_shutdown_retrans` times, which is unlimited by default
  (§9.2). The peer connection's SCTP transport reports `Closed` once its association is gone.
- SCTP coalesces requests to repeat an unchanged FORWARD TSN for one smoothed RTT
  (1–200 ms), or 200 ms before the first sample. `poll_timeout` exposes the repeat
  deadline. A new forward point or a retransmission timeout still triggers an
  immediate send. The RTT estimator accepts a first sample of zero milliseconds
  and retains fractional milliseconds between updates.
- SCTP stream resets no longer stall against a peer that has more than one reset request in flight,
  as pion, webrtc-rs 0.17 and rtc 0.21.1 do ([#349](https://github.com/webrtc-rs/rtc/issues/349)).
  When one of its requests was lost or overtaken, the next one was answered "Error - Bad Sequence
  Number". Such a peer drops a request on any response, so that request and every later one were
  lost, and data channels it closed stayed open on this side. A request up to 16 ahead of the next
  expected one is now held unanswered, and processed once the missing request arrives.
- An SCTP stream reset is answered by resetting the outgoing direction too when the stream id was
  reused while this side's previous reset of it still waited for its result. The new stream's reset
  was taken for one already answered, so a data channel the peer opened again on the id and closed
  never finished closing there. It needed the result to be lost or late, as on a lossy network, and
  came with rtc 0.21.2.
- `rtc_shared::ifaces::ifaces()` reports link-layer interfaces on tvOS, as on iOS and macOS. They
  were skipped there ([webrtc#984](https://github.com/webrtc-rs/webrtc/pull/984)).
- A message that reaches a peer in the same read sweep as the COOKIE-ACK (or COOKIE-ECHO) that
  completes its SCTP handshake is no longer dropped. The data now waits for
  `SCTPHandshakeComplete`, on which negotiated data channels open; it used to reach the data
  channel handler first and be discarded with `ErrDataChannelNotExisted`, after SCTP had already
  acknowledged it, so the first message the peer sent on a negotiated channel could be lost.
- ICE: a controlling agent now answers a Binding request that carries USE-CANDIDATE without
  ICE-CONTROLLING, and ignores the USE-CANDIDATE, instead of dropping it with
  `ErrUnexpectedStunrequestMessage`. Peers that always act as controlling can now complete ICE
  ([#299](https://github.com/webrtc-rs/rtc/issues/299)).
- ICE: the controlling agent now sends a triggered check (RFC 8445 §7.3.1.4) when a Binding
  request arrives on a pair it had marked Failed, so a late-opening direct path is no longer
  lost to the relay ([#282](https://github.com/webrtc-rs/rtc/issues/282)).
- Incoming RTCP reaches `get_stats()` again. Receiver reports, NACK, PLI and FIR now update the
  outbound stream's remote-inbound and feedback counts, and sender reports update the inbound
  stream. The read-side stats hook was lost when the interceptor started consuming RTCP
  ([#310](https://github.com/webrtc-rs/rtc/issues/310)).
- TURN: a Refresh, CreatePermission or ChannelBind rejected with 438 (Stale Nonce) is now sent
  again with the new nonce right away, as RFC 8489 §9.2.5 requires, up to three times in a row.
  With a server that rotates its nonces, a stale Refresh used to wait for the next scheduled one,
  half a lifetime away, and the allocation expired first; a stale ChannelBind dropped the
  binding, and binding the peer again on a new number was refused with 400 while the server
  kept the old one. A retried Refresh keeps its lifetime, so `close()` still releases the
  allocation, and the outcome of a retried CreatePermission, timeouts included, is reported
  under the id `create_permission()` returned ([#263](https://github.com/webrtc-rs/rtc/issues/263),
  [#267](https://github.com/webrtc-rs/rtc/issues/267),
  [#334](https://github.com/webrtc-rs/rtc/issues/334)).
- TURN: a refresh that nobody answers is now tried again in time. A ChannelBind that times out
  is sent again by the next packet to the peer, on the same channel number, instead of leaving a
  refreshed binding in `Refresh` until the server expires the channel, or a first one on Send
  indications. An allocation Refresh or a periodic permission refresh that times out is tried
  again after 5 s instead of a full interval later, which for an allocation is when it expires,
  and is reported as the new `Event::RefreshAllocationError` or `Event::RefreshPermissionsError`,
  with its transaction id and relayed address
  ([#294](https://github.com/webrtc-rs/rtc/issues/294)).

- Ignore unrelated post-handshake DTLS records without consuming the final-flight
  retry budget or modifying the completed handshake cache.

- Preserve the DTLS retransmission deadline when a repeated or incomplete peer flight
  arrives while waiting for the next flight.

- `rtc-crypto`'s AES-CTR keystream now uses a batched implementation instead of one
  `encrypt_block` call per 16-byte block, which defeated AES-NI / ARMv8 instruction pipelining.
  Roughly 9-10% faster on a 1200-byte SRTP payload.
- **SRTP no longer derives the HMAC key schedule on every packet.** `RTCCrypto::new_hmac` returns
  a keyed `Mac`, and `rtc-srtp` keys its SRTP and SRTCP MACs once per context instead of passing
  raw key bytes per packet. Roughly 40% faster per RTCP packet and 7% per 1200-byte RTP packet.
  A counting provider in `rtc-srtp/tests/provider_profiles.rs` guards the invariant.
- **DTLS CBC no longer derives its record MAC key on every record.** `CryptoCbc` holds two keyed
  `Mac` objects instead of passing raw key bytes to `prf_mac` per record: ~4% faster on encrypt and
  ~7% on decrypt, with the key schedule moving to epoch setup.
- STUN `MESSAGE-INTEGRITY` was measured against its pre-migration baseline and shows no regression
  (see `rtc-stun/benches/README.md`); it already used `ring`'s HMAC-SHA1 before G3.
- **The built-in `RTCRandom` implementations no longer read the operating system on every call.**
  DTLS generates a GCM explicit nonce and a CBC record IV per record; routing those through the
  backend's `SystemRandom` cost ~829 ns on `ring` and ~2196 ns on `aws-lc-rs`, against ~8 ns for
  the thread-local CSPRNG the pre-provider code used. They now use an OS-seeded, periodically
  reseeded thread-local CSPRNG, as BoringSSL and OpenSSL do internally. `SystemRandom` is still
  used where the backend owns the operation — keypair generation and signing. DTLS GCM encryption
  went from 1.015 µs to 262 ns per record. A deployment needing validated entropy everywhere
  supplies its own `RTCRandom`.
- **The `ring` provider composes RustCrypto's HMAC-SHA1.** `ring` exposes SHA-1 only as
  `HMAC_SHA1_FOR_LEGACY_USE_ONLY` and does not use the ARMv8 SHA-1 instructions: 4469 ns against
  RustCrypto's 1373 ns over a 1212-byte message. The built-in providers are already composite —
  AES-CTR, CCM, CBC and MD5 come from RustCrypto — so HMAC-SHA1 is composed the same way. This
  closes the gap without making `aws-lc-rs` the default, which would impose the `aws-lc-sys` C
  toolchain on every downstream build. SHA-256 stays on `ring`; `aws-lc-rs` keeps its own SHA-1.

**Net effect: every per-packet and per-record benchmark is at parity with or faster than the
pre-migration baseline on the default provider.** SRTP AES-CM/HMAC RTP encryption 1.725 µs before
and 1.723 µs after; DTLS GCM record encryption 270.5 ns before and 270.1 ns after; DTLS CBC 6-8%
faster than before. Context and epoch setup costs rose, which is the intended trade — key
schedules moved off the per-packet path. See the three `benches/README.md` files for the full
tables and methodology.

- Add RSA as an allowed private key kind in rtc_dtls::ConfigBuilder::
  validate- [PR #141](https://github.com/webrtc-rs/rtc/pull/141)
- `rtc-turn`: client permissions are now tracked per peer IP address, as RFC 8656 §9 specifies,
  instead of per IP and port. `Relay::send_to` to another port of an already-permitted IP no
  longer fails with `ErrNoPermission`, and permission refreshes send one XOR-PEER-ADDRESS per IP
  ([#304](https://github.com/webrtc-rs/rtc/issues/304)).

### Security

- `Debug` no longer prints secrets: the keys and salts of `SessionKeys` in `rtc-srtp`, the credential of
  `RTCIceServer`, and so of `RTCConfiguration`, and the passwords of `RTCIceParameters` and of `Url` in
  `rtc-ice`. Logs of an application that printed one of them with an earlier version contain the
  secrets.
- An SCTP receiver counts at most its receive buffer plus two `max_message_size` of incomplete
  messages against the receive buffer, each chunk at least 256 bytes. A message that would take
  more aborts the association with an Out of Resource cause (`ErrOutOfResource`). Received DATA
  under 1 KiB, or under a quarter of its packet, is copied out of the packet.

## [0.20.0] - 2026-07-31

### Added

- The `rtc` v0.20.0 is Sans-I/O protocol core with complete WebRTC stack (95%+ W3C API compliance)

[Unreleased]: https://github.com/webrtc-rs/rtc/compare/0.20.0...HEAD

[0.20.1]: https://github.com/webrtc-rs/rtc/compare/0.20.0...0.20.1

[0.20.0]: https://github.com/webrtc-rs/rtc/releases/tag/0.20.0
