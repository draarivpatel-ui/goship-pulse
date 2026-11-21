# Goship Pulse

A concurrent HTTP timing probe and local telemetry workbench using the Go standard library. Live runs use `net/http/httptrace` to record elapsed DNS, connection, TLS and first-response-byte timings. The static page starts from a bundled offline fixture, not a fresh measurement.

## Run

```bash
go run . -json https://example.com
go run . -analysis https://example.com
go run . -serve 127.0.0.1:8080
```

The server exposes `/api/health`, `/api/probe`, `/api/analysis`, `/analysis.js` and the dashboard. Probe targets, samples and histogram width are validated before a run. Nonfinite histogram widths are rejected. Probe endpoints fetch whatever URL the caller supplies, so keep `-serve` bound to a loopback address; binding it on a shared interface turns the bench into an open port scanner.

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

## Verify

Go 1.22 or newer and Node 18 or newer. No third-party packages.

```bash
go test ./...
npm test
```

## Files

- `main.go` contains probes, report aggregation, terminal output and server routes.
- `analysis.go` contains derived telemetry.
- `analysis.js` contains browser analytics shared with its tests.
- `index.html` contains the dashboard and labeled offline fixture.
- Go and Node test files cover invariants, numerical agreement, routes, markup and content.
- `DEVPOST_UPGRADE.md` records the completed repairs.

<!-- verification -->
