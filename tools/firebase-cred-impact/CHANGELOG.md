# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
