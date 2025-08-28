# Project Guardian 2.0 — Real‑time PII Defense (Deployment Strategy)

## Goal
Prevent PII egress across ingress/egress paths, internal tools, and logs with **low latency**, **horizontal scalability**, and **incremental adoption**.

---

## Where the solution lives (multi‑layered)

### 1) **API Gateway plugin (primary enforcement)**
- **Placement:** At the gateway/proxy in front of public and partner APIs (e.g., NGINX/Envoy/Kong plugin).
- **Why here:** Single choke point; sees **all request/response** payloads from external integrations where the incident originated.
- **Latency:** Inline, streaming **SSE/chunked-safe**; uses zero‑copy buffers and deterministic regex; optional async NER for large text with time‑budget (fail‑open for non-sensitive paths, fail‑closed for sensitive routes).
- **Scale:** Gateways are already horizontally scaled; plugin runs in‑process with worker threads.

### 2) **Sidecar container (service‑level safety net)**
- **Placement:** As a **Sidecar** next to services that construct logs/notifications or render internal UIs.
- **Why:** Catches PII **before logs** or templating systems write to sinks (Elastic, Loki, S3) or render internal pages.
- **Latency:** Unix socket / loopback hop; low overhead. Can be toggled per deployment via annotations/labels.

### 3) **DaemonSet tap (last-mile observability)**
- **Placement:** Kubernetes **DaemonSet** that tails node log files and app stdout/stderr to detect **residual PII** and raise alerts/retro‑redact in storage (e.g., S3 object rewriter).
- **Why:** Defense-in-depth + historical cleanup.

---

## Data path (streaming redaction)

1. **Gateway plugin** inspects request/response bodies and headers:
   - JSON, form-data, text, and NDJSON.
   - Uses **deterministic regex** for: Phone(10), Aadhaar(12, flexible separators), Passport(IN), UPI.
   - Uses **context rules** to evaluate **combinatorial PII** (name+email, email+address, ip+name, etc.).
   - **Redacts in-stream** with masking (prefix/suffix preservation) and adds `X-PII-Redacted: true` header.
   - **Event** with before/after hashes sent to Kafka (no content) for auditing.

2. **Sidecar** library/agent:
   - Exposes `POST /redact` and a **zero‑alloc gRPC** for high‑QPS services.
   - Drop‑in **logging handlers** (Python, Java, Node) that call `redact()` before emitting logs.
   - **SDK decorators** to protect internal UI templates and outbound notifications (SMS/Email/Push).

3. **DaemonSet**:
   - Watches log files, scrubs buffered lines in-flight to sinks; performs **retro-scrub** jobs via retain/rewrite policies.

---

## Architecture choices

- **Streaming parsing:** Simdjson/rapidjson for JSON; boundary-aware chunk redaction to preserve content-length for HTTP/1.1 when needed.
- **Rules engine:** Versioned YAML bundles distributed via ConfigMap + signed; hot‑reload in plugin and sidecar.
- **Risk tiers:** Routes tagged as `pii_strict` (block on detection), `pii_mask` (mask and continue), `observe` (sample only).
- **Telemetry:** Prometheus counters for matched patterns, redacted fields, latency buckets; exemplars for sampling traces (OpenTelemetry).
- **Secrets & Safety:** No PII samples stored; **hashed previews** and counts only. Redaction functions are **idempotent**.

---

## Rollout plan

1. **Shadow mode (observe-only)** on the gateway for external APIs that historically produced leaks.
2. **Progressive enablement** per route: `/orders/*`, `/partners/*`, `/notifications/*`.
3. **Library roll-in** to services that produce UI/log content; turn on Sidecar where template rendering exists.
4. **Sinks hardening:** reject unredacted payloads at log pipelines (Vector/Fluent Bit with WASM filter).
5. **SLOs:** P95 < 5 ms redaction overhead for payloads ≤ 64 KB; error-budgeted sampling for larger bodies.

---

## Cost & Scalability

- **Gateway plugin** leverages existing proxy fleet ⇒ **near-zero infra cost** beyond CPU cycles for regex.
- **Sidecar** opt-in for high-risk services; auto‑scaled by app pods.
- **DaemonSet** single per node; throttled retro-scrub tasks to off-peak windows.

---

## Failure modes & safeguards

- **Backpressure:** If redaction exceeds budget, switch to safe **truncate-and-mask** on specific keys.
- **Bypass controls:** mTLS and signed route manifests; CI checks to prevent introducing new PII keys.
- **Kill switches:** Per‑route annotations to disable or tighten policies quickly.

---

## Integration effort

- Start with **gateway plugin** (fastest ROI), ship SDK for app teams next.
- Provide **PII unit-test pack** and a **GitHub Action** that fails builds when sample payloads leak.

---

## Mapping to the provided architecture

- **/api/analyze** → points to Sidecar/Plugin redactor for ad‑hoc checks.
- **Logs SSE** → serve masked logs only; raw logs never leave the node.
- **Admin Panel** → manage rulesets, route tiers, and view safe metrics.
