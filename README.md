# ProxyShield

A self-hosted Layer-7 reverse proxy written from scratch in Go, using only the standard library. It learns each client's normal request rate and tightens automatically when that client spikes far above its own baseline, on top of a conventional set of application-layer defenses.

The full documentation lives in [`proxyshield/README.md`](proxyshield/README.md). This page is the short version.

## What it does

- **Adaptive rate limiting.** Per-device baseline over a rolling 5-minute window, with escalating penalties up to a hard block when the current rate exceeds a configurable multiple of that device's own baseline.
- **Rate limiting.** Token bucket and sliding window, configurable per path and method.
- **Device fingerprinting.** SHA-256 of IP, User-Agent, Accept-Language and Accept-Encoding, so clients behind one NAT are not lumped together.
- **WAF.** Regex SQL injection and XSS signatures over path, query, headers and body, with repeated URL and unicode-escape decoding before matching; Shannon-entropy check for encoded payloads.
- **Honeypots and blacklist.** Trap URLs trigger time-limited bans; static and runtime bans with background expiry.
- **Trusted-proxy `X-Forwarded-For` handling.** Fail-closed: the header is ignored unless the direct peer is in a configured CIDR list.
- **Circuit breaker, throttling, opt-in response cache, TLS, hot config reload.**
- **Observability.** Server-Sent-Events dashboard and a Prometheus `/metrics` endpoint.

## Request flow

```mermaid
flowchart TD
    A[Request] --> B[Trusted client IP resolution]
    B --> C[Device fingerprint]
    C --> D[Blacklist]
    D --> E[WAF]
    E --> F[Honeypot]
    F --> G[Rate limiter]
    G --> H[Adaptive baseline]
    H --> I[Throttle]
    I --> J{Cache hit?}
    J -- yes --> K[Serve from cache]
    J -- no --> L{Circuit breaker}
    L -- open --> M[Reject]
    L -- closed / half-open --> N[Reverse proxy to backend]
    N --> O[Cache store + event bus]
```

Any middleware can short-circuit the chain by writing a response. An internal event bus feeds the stats collector (`/stats`, `/metrics`) and the SSE dashboard.

## Repository layout

| Path | Contents |
| :-- | :-- |
| `proxyshield/proxyshield-core/` | The Go proxy: `cmd/`, `internal/{algorithm,config,dashboard,event,middleware,proxy}`, benchmark mode, Go tests per package |
| `proxyshield/demo-apikeys/` | "KeyVault", an Express + React API-key manager that the proxy protects, with an in-browser attack tester |
| `proxyshield/deploy/`, `Dockerfile`, `railway.json` | Container and Railway deployment |

## Quick start

```bash
git clone https://github.com/tejaspatil1936/ProxyShield.git
cd ProxyShield/proxyshield/proxyshield-core
go build -o proxyshield ./cmd/proxyshield/
./proxyshield --config config.json
```

Full demo (proxy, backend and frontend together): run `proxyshield/demo-apikeys/start.sh`. See the [detailed README](proxyshield/README.md) for ports, environment variables and the demo login.

## Status and limitations

- Scope is an educational / homelab-grade application proxy. It is **not** a volumetric DDoS solution.
- The WAF is a hand-written signature set. For production use, pair it with or replace it by a maintained ruleset such as OWASP Coraza with the Core Rule Set.
- The name collides with existing commercial products; see the detailed README.
