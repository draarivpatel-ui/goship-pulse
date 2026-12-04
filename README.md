# Goship Pulse

A concurrent HTTP timing probe and local telemetry workbench using the Go standard library. Live runs use `net/http/httptrace` to record elapsed DNS, connection, TLS and first-response-byte timings. The static page starts from a bundled offline fixture, not a fresh measurement.

**Live demo:** <https://aariv.xyz/goship-pulse/>

**Devpost submission:** [DEVPOST_SUBMISSION.md](DEVPOST_SUBMISSION.md)

## Run

```bash
go run . -json https://example.com
go run . -analysis https://example.com
go run . -serve 127.0.0.1:8080
```

The server exposes `/api/health`, `/api/probe`, `/api/analysis`, `/analysis.js`, `/slo-lab.js` and the dashboard. Probe targets, samples and histogram width are validated before a run. Nonfinite histogram widths are rejected. The two probe endpoints answer only loopback hostnames and require the local `X-Goship-Pulse-Probe: 1` header, which the dashboard sends and cross-site browser pages cannot add as a simple request. The Host check also closes the DNS-rebinding path around that header. Server probe endpoints connect only to public IP addresses; private, loopback, link-local and other non-public results are rejected before dialing. Keep `-serve` bound to a loopback address when untrusted users can reach the interface, because probing caller-supplied public URLs is the bench's purpose.

## Fleet analytics

| Readout | Calculation |
| --- | --- |
| Phase averages | Successful transport timings averaged by phase. Shares divide each mean by mean total; unattributed time reports the remainder. |
| Histogram | Valid nonnegative total latencies placed in bounded bins. If 512 bins would be exceeded, the effective width grows so the highest observed value remains represented. |
| Jitter | Per-target minimum, maximum, mean, population standard deviation and range divided by mean. |
| Health | Healthy share, transport errors, distinct targets, negotiated protocol and certificate expiry from populated chains. |
| Anomalies | Transport errors, total latency above `p99 * factor`, TLS-dominant probes and certificates within 14 days of expiry. |
| Report deltas | Actual percentile differences between two supplied reports. No invented comparison run is inserted. |

Both engines consume the same telemetry fields. A Go test runs the browser module on the same fixture and compares numerical phase, histogram, jitter and health outputs.

Analysis reports expose both requested histogram width and effective width derived from the displayed bin bounds. The effective width can grow to preserve the observed range within 512 bins.

The browser fleet deck redraws on each report and histogram-width change. Expired certificates remain the minimum when later samples contain valid certificates.

## SLO and incident replay lab

`slo-lab.js` is a pure, deterministic companion module that replays five bundled incident profiles (`healthy-edge`, `dns-resolver-spike`, `tls-handshake-stall`, `ttfb-origin-degradation`, `cert-expiry-error-burst`) plus the report the dashboard currently holds. Every fixture is offline replay data, never a live probe.

- The comparator computes p50/p95/p99 latency, transport phase shares including the unattributed remainder, jitter coefficient of variation per endpoint, healthy share, anomaly counts at a selectable `p99 * factor` cutoff, certificate minimums (expired stays minimum) and SLO pass or fail against a selectable `p95` or `p99` budget in milliseconds.
- The empirical CDF chart draws the sorted-sample step curve with p50, p95, p99 and SLO ceiling markers; the waterfall chart stacks DNS, TCP, TLS and server-wait segments per endpoint.
- Audited exports (JSON, formula-safe CSV, Markdown) carry one SHA-256 digest computed by a bundled FIPS 180-4 implementation over a canonical payload. The same digest shows on the page, and a verify plus tamper demo recomputes it.
- Lab state round-trips through a strict `#gsp=` bookmark hash. Malformed or hostile fragments fail closed to the default state.
- An in-page self-test runner executes the deterministic checks and reports the passing count.

## Verify

Go 1.22 or newer and Node 18 or newer. No third-party packages.

```bash
go test ./...
npm test
```

Verified on this tree: 63 Go tests and 390 Node tests pass, 453 in total. The in-page lab runner reports 22 of 22 deterministic self-tests passing.

## Files

- `main.go` contains probes, report aggregation, terminal output and server routes.
- `analysis.go` contains derived telemetry.
- `analysis.js` contains browser analytics shared with its tests.
- `slo-lab.js` contains the incident replay comparator, export digesting, hash codec and self-tests.
- `index.html` contains the dashboard, the SLO lab section and a labeled offline fixture.
- Go and Node test files cover invariants, numerical agreement, routes, markup and content.
- `DEVPOST_UPGRADE.md` records the completed repairs.

<!-- verification -->
