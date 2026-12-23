# API stability policy

This document records how `rtc` and the protocol subcrates keep their public API extensible.
It exists because `#[non_exhaustive]` and trait sealing **cannot be introduced after 1.0** —
adding either is itself a breaking change, so the window closes when the major version lands.

The async wrapper keeps its own copy of this policy plus its trait decisions in
`webrtc/docs/semver.md`.

## The rule

> Every public struct and every public enum is `#[non_exhaustive]`. There are no exceptions.

A type that looks closed today can still need a field or a variant tomorrow, and deciding case
by case has a cost of its own: each exception must be argued for, recorded and kept in mind. One
rule can be checked by a tool.

Because `rtc` re-exports all 15 protocol subcrates wholesale —

```rust
pub use {datachannel, dtls, ice, interceptor, mdns, media, rtcp, rtp,
         sansio, sctp, sdp, shared, srtp, stun, turn};
```

— their entire public surface is part of `rtc`'s public API and is frozen at 1.0 alongside it.
The subcrates are in scope for this policy, not an afterthought.

A struct with a private field needs no attribute: code outside its crate already cannot build it
with a literal or match it without `..`.

One exception: **the `rustls` types that the feature `turn-tls` brings in are not covered**. These are the
`rustls` module of `rtc_turn::tls` and what names a type of it there, such as `TurnTlsTrust::Verifier`,
`TurnTlsConfig::with_crypto_provider`, and the errors. `rustls` is at 0.x, and a minor release of `rtc` may
move to a new version of it. `TurnTlsConfig::new` with `TurnTlsTrust::Roots` names no such type, and is
covered.

Items with `#[doc(hidden)]` are not covered either. They are public only because `rtc` needs them from
another crate of this workspace. In `rtc-ice` these are the `sped` module, `Event::EmbeddedDtlsPacket` and the
six methods of `Agent` for SPED: `start_sped`, `send_handshake_flight`, `conclude_sped`,
`discard_handshake_flight`, `acknowledge_direct_dtls_packet` and `sped_status`. An application turns SPED on
with `SettingEngineBuilder::with_ice_sped`, which is covered.

No other public item names a type of `rustls` or `rcgen`. `CertificateDer` is from `rustls-pki-types`, which is
at 1.x.

## The check

Clippy's `exhaustive_structs` and `exhaustive_enums` lints are set to `deny` in the workspace's
`Cargo.toml`, and every crate takes them with `[lints] workspace = true`. CI also passes them on
the command line for the whole workspace with all features, so neither a new crate that forgets
to opt in nor a type behind a feature gets past it. To run the same check:

```sh
cargo clippy --workspace --all-features -- -D clippy::exhaustive_structs -D clippy::exhaustive_enums
```

Do not silence it with `#[allow]`.

## What it means for callers

`#[non_exhaustive]` has no effect inside the defining crate. It does affect every other crate,
including the other crates of this workspace and a crate's own examples, integration tests,
benchmarks and doc tests, which are separate compilation units.

- A struct cannot be built with a literal, not even with `..Default::default()`. A pattern that
  names its fields ends in `..`. Reading and assigning public fields works as before.
- A tuple struct cannot be built or matched as `Name(value)`, nor a unit struct as `Name`.
- A `match` on an enum needs a `_` arm. Prefer a fallback that degrades safely (skip the packet,
  return `Unspecified`) over `unreachable!()`.

So each struct that other crates build has another way to be built:

| Kind | How to build it | Example |
|---|---|---|
| With a `Default` | `default()`, then `with_` methods or field assignments | `RTCIceServer::default().with_urls(urls)` |
| Without one | `new(..)` | `TaggedRTCMessage::new(now, message)` |
| Wrapper | `new(value)` | `AssociationHandle::new(0)` |
| Unit struct | `default()` | `OpusPacket::default()` |

A `with_` method for an `Option` field takes the inner value. To pass on an `Option`, assign the
field.

## When adding a new public item

- **New public type**: mark it `#[non_exhaustive]`. If applications build it, give it a `Default`
  and `with_` methods, or a `new` whose parameters are the values it cannot do without.
- **New field**: minor release, if the type has a `Default` and the field's default keeps the
  behaviour it had. A new parameter of `new` is a breaking change; add a `with_` method instead.
- **New variant**: minor release, no breakage.
