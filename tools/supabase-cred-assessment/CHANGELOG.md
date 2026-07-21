# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-07-21

### Added
- Safe-by-default, read-only impact assessment for a leaked Supabase
  credential, covering JWT inspection, discovery, permissions, database,
  storage, auth, attribution, and a consolidated impact matrix.
- `supabase-assess` console entry point (Typer CLI).
- PEP 621 packaging with single-sourced version, Ruff/Black/mypy configuration,
  and an offline pytest suite.

[Unreleased]: https://github.com/ajtazer/ajtazer/compare/supabase-credential-assessor-v1.0.0...HEAD
[1.0.0]: https://github.com/ajtazer/ajtazer/releases/tag/supabase-credential-assessor-v1.0.0
