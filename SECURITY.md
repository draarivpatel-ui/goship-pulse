# Security policy

## Reporting a vulnerability

Use the private GitHub Security Advisory form at [Report a vulnerability](https://github.com/draarivpatel-ui/goship-pulse/security/advisories/new). Do not open a public issue, pull request or discussion with exploit details.

Do not include real target hostnames, authentication material, cookies, private network addresses or production telemetry in a report. Use loopback services, example domains and synthetic captures.

## Supported versions

| Version | Status |
| --- | --- |
| Latest `main` | Supported |
| Older snapshots and release binaries | Unsupported |

Goship Pulse is a local HTTP timing probe and telemetry workbench. Security fixes are applied to the latest public source snapshot.

## Scope

In scope:

- Server-side request forgery protections failing around probe target validation, redirects, scheme handling or loopback binding expectations.
- Remote input that crashes the Go server, bypasses validation or causes unbounded memory, goroutine or histogram growth.
- DOM cross-site scripting through probe output, telemetry fields, incident replay state, bookmark fragments or exported reports.
- Formula injection or delimiter confusion in JSON, CSV or Markdown exports.
- Release-build or workflow behavior that publishes artifacts outside the intended manual release process.

Out of scope:

- The documented risk of exposing the probe server on a shared interface. The server must remain bound to loopback unless the operator deliberately accepts that risk.
- Latency, availability or certificate properties of third-party probe targets.
- Go runtime or browser vulnerabilities outside this repository.
- Target URLs intentionally supplied by the local operator.

## Coordinated disclosure

- Acknowledgment target: within 3 business days.
- Initial triage target: within 14 calendar days.
- Fix or mitigation target: within 90 calendar days for confirmed reports, adjusted by mutual agreement when exploitation or user risk requires a different date.

Please allow coordinated disclosure before publishing exploit details. Fixed versions will be listed here with their advisory links.
