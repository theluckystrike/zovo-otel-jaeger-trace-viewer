# OTel & Jaeger Trace Viewer for VS Code

Inspect OpenTelemetry OTLP JSON (`*.otlp.json`, `*.otel-trace.json`), Jaeger exports (`*.jaeger.json`) and Zipkin v2 span captures (`*.zipkin.json`, `*.spans.json`) locally with zero network calls. Runs 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Distributed tracing exporters write nested JSON structures packed with nanosecond timestamps, parent-child span IDs, resource attributes and tag arrays. This extension parses them statically in plain JavaScript without spinning up a local Jaeger backend or uploading production trace dumps to a cloud UI.

![OTel & Jaeger Trace Viewer showing spans, durations, service metadata and findings](https://github.com/theluckystrike/zovo-otel-jaeger-trace-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- OpenTelemetry OTLP JSON exports (`*.otlp.json`, `*.otel-trace.json`).
- Jaeger UI and API JSON trace dumps (`*.jaeger.json`).
- Zipkin v2 JSON span arrays (`*.zipkin.json`, `*.spans.json`).

## The free part

- Summary bar shows trace dialect, trace ID count, span count, service count and flagged findings.
- Main table lists every span and service resource with operation name, service scope, duration, status and risk indicators.
- Spans & Latency view isolates slow spans, error statuses and repeated N+1 database operations sorted by duration.
- Services & Meta view shows service names, SDK versions, host metadata and span counts per service.
- Findings view flags error spans, slow spans, N+1 repeated queries, orphan spans with missing parents, leaked workstation paths and Authorization headers or secrets in span tags.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown latency and security audit for one OTLP, Jaeger or Zipkin trace file or a folder, compare two trace captures in Markdown to spot latency regressions or new error spans, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw OTLP and Jaeger JSON dumps bury critical latency bottlenecks, HTTP 5xx errors and leaked Bearer tokens inside thousands of lines of `key/value` attribute arrays and nanosecond timestamps. Opening them in a local table viewer highlights slow spans, N+1 query loops and accidental credential leaks immediately without sending trace files outside your machine.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-otel-jaeger-trace-viewer/](https://vscode.zovo.one/extensions/zovo-otel-jaeger-trace-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [OTel Collector Config Viewer](https://open-vsx.org/extension/zovo/zovo-otel-config-viewer)
- [Prometheus Config Viewer](https://open-vsx.org/extension/zovo/zovo-prometheus-viewer)
- [Kubernetes Manifest Viewer](https://open-vsx.org/extension/zovo/zovo-k8s-manifest-viewer)
