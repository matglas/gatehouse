# Third-party notices

gatehouse is distributed under the Apache License 2.0 (see `LICENSE`). It
includes the Go modules listed below, vendored under `vendor/` so that the
default build is offline and reproducible. Each module remains under its own
license; the full license text is kept next to the vendored source at the path
shown. The `vendor/` license files must not be removed.

This inventory follows `go.mod` and `vendor/modules.txt`.

## Direct dependencies

| Module | Version | License | Copyright notice | Vendored license |
|---|---|---|---|---|
| `github.com/go-webauthn/webauthn` | v0.15.0 | BSD-3-Clause | Copyright (c) 2025 github.com/go-webauthn/webauthn authors | `vendor/github.com/go-webauthn/webauthn/LICENSE` |
| `mvdan.cc/sh/v3` | v3.12.0 | BSD-3-Clause | Copyright (c) 2016, Daniel Martí. All rights reserved. | `vendor/mvdan.cc/sh/v3/LICENSE` |
| `gopkg.in/yaml.v3` | v3.0.1 | MIT AND Apache-2.0 (dual) | Copyright (c) 2006-2011 Kirill Simonov (MIT portions); Copyright (c) 2011-2019 Canonical Ltd (Apache-2.0 portions) | `vendor/gopkg.in/yaml.v3/LICENSE`, `vendor/gopkg.in/yaml.v3/NOTICE` |

## Transitive dependencies

| Module | Version | License | Copyright notice | Vendored license |
|---|---|---|---|---|
| `github.com/fxamacker/cbor/v2` | v2.9.0 | MIT | Copyright (c) 2019-present Faye Amacker | `vendor/github.com/fxamacker/cbor/v2/LICENSE` |
| `github.com/go-viper/mapstructure/v2` | v2.4.0 | MIT | Copyright (c) 2013 Mitchell Hashimoto | `vendor/github.com/go-viper/mapstructure/v2/LICENSE` |
| `github.com/go-webauthn/x` | v0.1.26 | BSD-3-Clause | Copyright (c) 2021-2023 github.com/go-webauthn authors | `vendor/github.com/go-webauthn/x/LICENSE` |
| `github.com/golang-jwt/jwt/v5` | v5.3.0 | MIT | Copyright (c) 2012 Dave Grijalva; Copyright (c) 2021 golang-jwt maintainers | `vendor/github.com/golang-jwt/jwt/v5/LICENSE` |
| `github.com/google/go-tpm` | v0.9.6 | Apache-2.0 | No copyright line in the vendored license text | `vendor/github.com/google/go-tpm/LICENSE` |
| `github.com/google/uuid` | v1.6.0 | BSD-3-Clause | Copyright (c) 2009,2014 Google Inc. All rights reserved. | `vendor/github.com/google/uuid/LICENSE` |
| `github.com/x448/float16` | v0.8.4 | MIT | Copyright (c) 2019 Montgomery Edwards⁴⁴⁸ and Faye Amacker | `vendor/github.com/x448/float16/LICENSE` |
| `golang.org/x/crypto` | v0.43.0 | BSD-3-Clause | Copyright 2009 The Go Authors. | `vendor/golang.org/x/crypto/LICENSE` |
| `golang.org/x/sys` | v0.37.0 | BSD-3-Clause | Copyright 2009 The Go Authors. | `vendor/golang.org/x/sys/LICENSE` |

## Notes

- `gopkg.in/yaml.v3` is dual-licensed. Files ported from libyaml remain under
  the MIT license; the remaining project files are under Apache-2.0. The
  vendored `LICENSE` file contains both texts and `NOTICE` carries Canonical's
  attribution.
- The macOS Touch ID helper (`cmd/gatehouse-touch`) uses only Apple system
  frameworks (Foundation, Security, CryptoKit, LocalAuthentication). It has no
  third-party Swift package dependencies.

## Optional Rust notifier

`tools/gatehouse-notify` is an optional, separately built desktop popup. It is
not part of the Go module, `vendor/`, `make build`, `make test`, or
`make install`, and its dependencies are not vendored here. Building it with
Cargo fetches the pinned Rune framework and their transitive crates from
crates.io and the Rune Git repository; each remains under its own license. Run
`cargo tree` or `cargo metadata` in `tools/gatehouse-notify` for the exact set.

| Direct dependency | License |
|---|---|
| `rune` (github.com/anomalyco/rune) | MIT |
| `serde` | MIT OR Apache-2.0 |
| `serde_json` | MIT OR Apache-2.0 |
| `minreq` | ISC |
- No third-party code is copied into the project outside `vendor/`. If a
  dependency changes or is added, update this file and retain its license text
  in `vendor/`.
