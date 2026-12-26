# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Breaking for scripts:** nothing is sent until the operator confirms they are
  authorized, by typing the target host or passing `--i-am-authorized`. The
  confirmation is recorded in every report. The web UI has a matching checkbox.

### Added
- The exact `curl` command behind each finding, and what it returned, in
  `report.md` and `report.html`, with the key left out.
- `inconclusive` and `unknown` results in the privilege matrix.

### Fixed
- Tables protected by RLS were reported HIGH as "publicly readable". Only a
  returned row now counts; an empty result is an INFO finding.
- `--write-probes` reported CRITICAL "accept writes" for zero-row writes, which
  succeed whatever RLS says. They are now inconclusive.
- An expired or revoked `service_role` key was still rated CRITICAL. A key that is
  expired or refused, and that no request succeeded with, is now an INFO finding.
- An empty bucket listing no longer counts as read access.
- An RPC that was found but never executed no longer shows as allowed.
- A request that is still rate-limited after retries is no longer reported as
  denied.
- The web UI had the same wrong verdicts, and now gives the same rating as the CLI.
- MEDIUM and HIGH badges were hard to read.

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
