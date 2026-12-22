# ADR 0001 — Pinned default and release toolchain

## Status

Accepted (0.4.0), updated by `.11.12` on 2026-10-31. The default and release
pin remains `nightly-2026-05-11`; Linux/macOS also check, test and package on
stable Rust. The pinned `oraclemcp-driver-cx` 0.10.0 driver's own source is stable-clean,
and both driver and server now disable defaults for asupersync 0.3.9 while
retaining the features they use. The `nightly-outcome-try` feature is forbidden
by the feature-tree checks. Windows still requires nightly for
`windows_by_handle` in `oraclemcp-core` and `oraclemcp-audit`.

The original context, decision and July correction below are historical. The
implemented opt-out resolves their non-Windows review trigger without changing
the default/release pin. Current requirements live in
[`docs/toolchain.md`](../toolchain.md).

## Context

`oraclemcp` is engine-free pure Rust with the thin `oracledb` driver compiled
in. The workspace has no stable MSRV because **asupersync 0.3.9** — the async
runtime the transport and DB seam run on — uses nightly-only language features
(`#![feature(try_trait_v2)]` and `try_trait_v2_residual`). The pinned `oracledb`
0.8.4 driver itself is **stable-clean**: it is *not* the reason for the nightly
pin. Asupersync is pre-1.0 and still moving, and `try_trait_v2` is unstable.

We could chase a stable MSRV by forking the runtime, vendoring patched
dependencies, or dropping the thin driver for a thick (Instant Client / ODPI-C)
path. Each trades the project's core property — a single self-contained binary
with no native Oracle client — for toolchain convenience.

## Decision

Pin the toolchain to a single nightly (`nightly-2026-05-11`, recorded in
`rust-toolchain.toml`) and accept the nightly dependency for as long as
asupersync requires those nightly-only language features. The pin is
**build-time only**: the shipped binary and the `ghcr.io/muhdur/oraclemcp`
runtime image carry no Rust toolchain and have no runtime dependency on nightly.
Operators run a plain native binary. CI, `release.yml`, and `docker.yml` all
build on the pinned toolchain.

## Consequences

- The single-binary, no-Instant-Client deployment story is preserved (the main
  reason the project exists).
- Source builders (`cargo install`) must use the pinned toolchain; operators who
  use the released binary or image are unaffected.
- We carry the maintenance cost of bumping the pin deliberately and re-running
  the gates, rather than tracking stable automatically.
- Documentation must repeatedly clarify "nightly is build-time-only" because it
  reads as a runtime requirement to newcomers (see `docs/operations.md` §1).

## Correction (2026-07-16, bead `oraclemcp-yi2z`)

The decision above stands — the pin is real and still required — but two factual
statements in it are **wrong**, and they matter because they point the review
trigger at the wrong lever. Left in place above as the record of what was
decided; corrected here:

1. **"asupersync requires nightly-only language features" is inaccurate.**
   asupersync gates them behind its `nightly-outcome-try` cargo feature
   (`asupersync-0.3.5/src/lib.rs:52-53`). The feature is opt-in — it is merely
   in asupersync's `default` set. A consumer that opts out does not get it.
2. **"the driver is not the reason for the pin" is inaccurate.** The pinned `oraclemcp-driver-cx` 0.10.0 driver's own source is stable-clean,
   but up to 0.9.3 it declared its asupersync dependency **without
   `default-features = false`**, so cargo feature unification re-enabled the
   nightly feature for the whole graph — overriding this workspace's own opt-out.
   `cargo tree -i asupersync -e features` showed `asupersync feature "default"
   <- oraclemcp-driver-cx`. It was the proximate cause; 0.10.0 turns the default
   features off.
3. **Missed at the time:** on **Windows**, `oraclemcp-core` independently needs
   `windows_by_handle` for `MetadataExt::number_of_links` (hard-linked-lock
   refusal). Windows needs nightly even if 1 and 2 are resolved.

## Review trigger (corrected)

Two levers, not one — and the first needs nobody upstream:

- **Now, and independently of any upstream release:** evaluate having `oraclemcp-driver-cx`
  set `default-features = false` on asupersync (keeping `proc-macros`, its other
  default). Neither driver nor server source uses the nightly syntax, so this may
  drop the requirement outright on non-Windows. Tracked by `oraclemcp-yi2z`;
  **prove it builds and gates green on stable before dropping the pin.**
- **Upstream:** `try_trait_v2` / `try_trait_v2_residual` stabilizing, or
  asupersync dropping the feature from its defaults, would resolve it without
  the driver change.
- **Windows:** additionally needs `windows_by_handle` (rust-lang/rust#63010) to
  stabilize, or a stable replacement for `number_of_links`.

The concrete procedure for bumping the pin in the meantime — when, the exact
files to edit, how to validate, and how to roll back — lives in
[`docs/toolchain.md`](../toolchain.md).
