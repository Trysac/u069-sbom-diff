# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add the `skill/sbom-diff/` agent skill (`SKILL.md`, references and a standalone script) to compare two CycloneDX SBOMs.
- Add `sbom-diff`: compare two CycloneDX 1.4-1.6 JSON SBOMs by normalised purl (added, removed, upgrade, downgrade, changed, license changes) with text/JSON reports and CI exit codes via `--fail-on`.
- Initial project structure from the factory utility template.
