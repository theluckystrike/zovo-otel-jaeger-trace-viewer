# Changelog

## 0.1.0

- Offline custom editor for OpenTelemetry OTLP (`*.otlp.json`, `*.otel-trace.json`), Jaeger (`*.jaeger.json`) and Zipkin v2 (`*.zipkin.json`, `*.spans.json`) JSON trace files.
- Parses span durations, parent-child relationships, status codes, service resources and attributes without running a collector or backend.
- Flags error spans, slow spans, repeated N+1 database calls, orphan spans, local workstation path leaks and embedded secrets or Authorization headers in span tags.
- Pro tools (1 free try each): Markdown audit, two-trace latency diff, and local Markdown/CSV inventory export.
