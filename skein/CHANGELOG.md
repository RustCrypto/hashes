# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.2.1 (UNRELEASED)
### Added
- Cover reset behavior in known-answer tests ([#984])

### Fixed
- `AlgorithmName` implementations ([#930])

### Changed
- Bumped MSRV to 1.88 ([#990])

[#930]: https://github.com/RustCrypto/hashes/pull/930
[#984]: https://github.com/RustCrypto/hashes/pull/984
[#990]: https://github.com/RustCrypto/hashes/pull/990

## 0.2.0 (2026-04-10)
### Added
- `alloc` crate feature ([#678])

### Changed
- Edition changed to 2024 and MSRV bumped to 1.85 ([#652])
- Relax MSRV policy and allow MSRV bumps in patch releases
- Update to `digest` v0.11
- Replace type aliases with newtypes ([#678])
- Implementation of the `SerializableState` trait ([#716])

### Removed
- `std` crate feature ([#678])

[#652]: https://github.com/RustCrypto/hashes/pull/652
[#678]: https://github.com/RustCrypto/hashes/pull/678
[#716]: https://github.com/RustCrypto/hashes/pull/716

## 0.1.1 (2025-04-23)
### Fixed
- Implementation for output sizes not multiple of 8 ([#682])

[#682]: https://github.com/RustCrypto/hashes/pull/682

## 0.1.0 (2023-06-09) [YANKED]
- Initial release ([#483])

[#483]: https://github.com/RustCrypto/hashes/pull/483
