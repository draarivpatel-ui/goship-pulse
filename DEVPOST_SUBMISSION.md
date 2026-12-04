# Goship Pulse - Devpost Submission

## Elevator pitch

Goship Pulse is a bench instrument for HTTP latency: it decomposes requests into DNS, TCP, TLS, and first-byte phases, then turns the resulting telemetry into fleet analytics, incident replay, and digest-verified reports. The public page is honest about its offline fixture, while the Go binary performs real concurrent probes locally.

## Links

- Live demo: <https://aariv.xyz/goship-pulse/>
- Repository: <https://github.com/draarivpatel-ui/goship-pulse>

## 60-second judge demo script

- **0:00-0:08** Open the live demo. Explain that the static page loads a labeled bundled fixture rather than pretending to run a live network probe; local live probing is done with the Go server.
- **0:08-0:18** Tour the instrument face: status LEDs and UTC clock at the top, summary readouts, the **Phase timing waterfall**, and the **Latency distribution** with percentile cards. The legend names DNS lookup, TCP connect, TLS handshake, server wait, and other time.
- **0:18-0:27** In **TLS inspector**, switch between **Cipher suite** and **Certificate chain**. Then open the **Export** tabs for **JSON**, **CLI**, and **curl**, showing that the same report can move into a terminal workflow.
- **0:27-0:36** Scroll to **Fleet analysis**. Drag **Histogram bucket (ms)** and press **Recompute**. Point out the four cards: **Phase share**, **Latency buckets**, **Jitter by endpoint**, and **Health & anomalies**.
- **0:36-0:48** In **SLO and incident replay lab**, choose the **DNS resolver spike** or **TLS handshake stall** profile button. Change **SLO basis** between `p99` and `p95`, adjust **SLO budget (ms)**, and point to the comparator columns for p50, p95, p99, dominant phase, jitter CV, anomalies, minimum certificate days, and SLO pass/fail.
- **0:48-1:00** Show the transport waterfall and empirical latency CDF for the selected incident. Finish by pressing **Verify digest**, then **Tamper demo**, and finally **Run self tests**: judges see offline replay, export integrity, and regression checks in one flow.

## Inspiration

Latency incidents are often described with a single average even though the fix depends on where time is spent. Goship Pulse was inspired by hardware bench instruments and incident reviews: give an operator a trustworthy signal, decompose it into phases, and make the evidence portable enough to attach to a postmortem.

## What it does

- Probes up to 12 endpoints concurrently from the Go binary and records DNS, connection, TLS, and first-response-byte timing with `net/http/httptrace`.
- Draws waterfall, histogram, percentile, certificate, jitter, health, and anomaly views from the same telemetry model.
- Replays five deterministic incident profiles: healthy edge fleet, DNS resolver spike, TLS handshake stall, TTFB origin degradation, and certificate expiry/error burst.
- Compares p50/p95/p99 latency, phase shares, jitter coefficient of variation, SLO pass/fail, and anomaly counts.
- Exports JSON, formula-safe CSV, Markdown, and share links carrying a SHA-256 digest over a canonical payload.
- Uses loopback binding, a local probe header, Host validation, and public-IP checks to reduce misuse of the local probe routes.

## How we built it

The probe, terminal output, report aggregation, and local server are written in Go with the standard library. Browser analytics are implemented in `analysis.js`, while `slo-lab.js` contains the deterministic replay comparator, bookmark codec, export digests, and self-tests. Go and JavaScript tests compare numerical behavior on shared fixtures so the two implementations stay aligned. The dashboard itself is dependency-free HTML, CSS, SVG, and JavaScript.

## Challenges

- Separating real probe evidence from bundled replay data without misleading the user.
- Keeping percentile, histogram, jitter, certificate, and anomaly calculations consistent across two languages.
- Closing local probe abuse paths such as cross-site requests, DNS rebinding, and non-public address resolution.
- Canonicalizing exports enough that a digest survives formatting while still producing useful JSON, CSV, and Markdown artifacts.

## Accomplishments

- Real concurrent probing plus a safe static demo artifact.
- A documented verification state of 63 Go tests and 390 Node tests, 453 total, with 22 deterministic in-page lab self-tests.
- Incident replay that is explicit, seeded into the page, and exportable rather than hand-waved.
- Defensive route design and formula-safe CSV handling included as test-covered behavior.

## What we learned

Network measurement UX is mostly trust design. Labels must distinguish live data from replay data, security controls must be visible in the route design, and every derived number needs a reproducible definition. We also learned how valuable a small shared fixture is when checking numerical parity across Go and JavaScript.

## What's next

- Add scheduled probe campaigns and historical report comparison.
- Support additional export destinations and signed report bundles.
- Expand incident playback with user-supplied offline captures.
- Add more detailed accessibility audits for the dense chart surfaces.

## Assistance disclosure

A machine-learning coding assistant helped draft this submission narrative and metadata polish. The author reviewed the repository, checked the claims against the real interface, and remains responsible for the final submission.

## Local verification

Exact test command verified in `package.json`:

```bash
npm test
```

The script runs `node --test`. The Go companion command documented in the repository is:

```bash
go test ./...
```
