# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Breaking for scripts:** nothing is sent until the operator confirms they are
  authorized, by typing the project id or passing `--i-am-authorized`. The
  confirmation is recorded in every report. The web UI has a matching checkbox.

### Added
- Reproduction section in `report.md` and `report.html`: the exact `curl` command
  behind each finding and the status it returned, with the key left out.
- "List" in the Storage privilege matrix.

### Fixed
- A publicly readable Firestore database or Storage bucket was missed, and rated
  below a locked one, because the probe's `404` was read as "not found".
- The read-only email sign-up probe was really an anonymous sign-in. It created an
  account wherever anonymous auth is enabled, and reported the wrong provider's
  status.
- A revoked or expired API key was reported as live.
- `--active` now deletes the auth accounts it creates.
- A publicly listable Storage bucket now counts towards the risk rating.
- The web UI had the same wrong verdicts, and now gives the same rating as the CLI.
- Verdict tags and risk badges were hard to read, especially in light mode.

### Security
- Sign-in tokens from `--active` runs are no longer stored in `raw_results.json`.

## [1.0.0] - 2026-07-21

### Added
- Read-only, safe-by-default impact assessment for exposed Firebase
  credentials, orchestrated across identification, fingerprinting, auth,
  Firestore, Realtime Database, Storage, Cloud Functions, and security-rule
  phases.
- `firebase-impact` console entry point (Typer CLI).
- Markdown, HTML, and JSON report generation.
- PEP 621 packaging with single-sourced version, Ruff/Black/mypy configuration,
  and an offline smoke test suite.

[Unreleased]: https://github.com/ajtazer/ajtazer/compare/firebase-impact-tool-v1.0.0...HEAD
[1.0.0]: https://github.com/ajtazer/ajtazer/releases/tag/firebase-impact-tool-v1.0.0
