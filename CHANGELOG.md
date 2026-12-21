# Changelog

## Unreleased

### Added

- Add persistent store and CLI over the component model (2026-12-06, `7466345`)

### Fixed

- mutex poison recovery via into_inner (2026-12-08, `7d6115d`)
- duration_since(UNIX_EPOCH).unwrap() -> unwrap_or_default (pre-epoch clock safety) (2026-12-08, `510b1d0`)

### Changed

- real krb5.conf parser + client tool backend (2026-12-07, `14dc779`)
- Update wiki: Standardize format with AAA pattern, principles, architecture (2026-11-22, `758fdd8`)
