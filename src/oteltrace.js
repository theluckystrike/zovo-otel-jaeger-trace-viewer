'use strict';
// Offline parser and auditor for OpenTelemetry OTLP JSON, Jaeger JSON and Zipkin v2 JSON traces.

const SECRET_RE = /(?:Bearer\s+[A-Za-z0-9._~+/=-]{12,}|sk_(?:live|test)_[0-9a-zA-Z]{16,}|ghp_[0-9a-zA-Z]{20,}|AKIA[0-9A-Z]{16}|eyJ[a-zA-Z0-9_-]{12,}\.[a-zA-Z0-9_-]{12,}\.[a-zA-Z0-9_-]{8,}|(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|db\.password|authorization)\s*[=:]\s*["']?[A-Za-z0-9._~+/=-]{8,}|(?:postgres|mysql|mongodb|redis):\/\/[^:\s]+:[^@\s]+@)/i;
const LOCAL_PATH_RE = /(?:\/Users\/[A-Za-z0-9._-]+\/|\/home\/[A-Za-z0-9._-]+\/|[A-Z]:\\Users\\[A-Za-z0-9._-]+\\)/;

function fmtMs(ms) {
  if (!Number.isFinite(ms)) return 'n/a';
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  if (ms >= 1) return `${ms.toFixed(1)} ms`;
  return `${Math.round(ms * 1000)} us`;
}

function otlpAttrVal(v) {
  if (!v || typeof v !== 'object') return v;
  if ('stringValue' in v) return v.stringValue;
  if ('intValue' in v) return Number(v.intValue);
  if ('doubleValue' in v) return Number(v.doubleValue);
  if ('boolValue' in v) return Boolean(v.boolValue);
  if (v.arrayValue && Array.isArray(v.arrayValue.values)) return v.arrayValue.values.map(otlpAttrVal).join(', ');
  return JSON.stringify(v);
}

function attrsToMap(attrs) {
  const out = {};
  if (Array.isArray(attrs)) {
    for (const a of attrs) {
      if (a && typeof a.key === 'string') {
        out[a.key] = 'value' in a ? otlpAttrVal(a.value) : a.val;
      }
    }
  } else if (attrs && typeof attrs === 'object') {
    for (const [k, v] of Object.entries(attrs)) out[k] = v;
  }
  return out;
}

function makeRow({ index, line, name, scope, kind, badge, value, sharePct, attrs, rawObj, findings }) {
  const f = findings || [];
  const errorCount = f.filter((x) => x.severity === 'error').length;
  const warningCount = f.filter((x) => x.severity === 'warning').length;
  const risk = errorCount > 0 ? 'error' : warningCount > 0 ? 'warning' : 'ok';
  const security = errorCount > 0
    ? `${errorCount} error${errorCount > 1 ? 's' : ''}`
    : warningCount > 0
      ? `${warningCount} warning${warningCount > 1 ? 's' : ''}`
      : 'ok';
  return {
    index,
    line,
    name,
    scope,
    kind,
    badge,
    value,
    sharePct: sharePct || '—',
    risk,
    security,
    errorCount,
    warningCount,
    findings: f,
    attrs: attrs || {},
    raw: JSON.stringify(rawObj, null, 2).slice(0, 4000),
  };
}

function extractSpans(data) {
  // 1. OpenTelemetry OTLP JSON: { resourceSpans: [...] }
  if (Array.isArray(data.resourceSpans)) {
    const spans = [];
    const services = new Map();
    for (const rs of data.resourceSpans) {
      const resAttrs = attrsToMap(rs.resource && rs.resource.attributes);
      const svc = String(resAttrs['service.name'] || 'unknown-service');
      if (!services.has(svc)) services.set(svc, { name: svc, attrs: resAttrs, spans: 0 });
      const scopes = Array.isArray(rs.scopeSpans) ? rs.scopeSpans : (Array.isArray(rs.instrumentationLibrarySpans) ? rs.instrumentationLibrarySpans : []);
      for (const sc of scopes) {
        const lib = (sc.scope && sc.scope.name) || (sc.instrumentationLibrary && sc.instrumentationLibrary.name) || 'default';
        for (const sp of sc.spans || []) {
          const startNs = Number(sp.startTimeUnixNano || 0);
          const endNs = Number(sp.endTimeUnixNano || startNs);
          const durMs = Math.max(0, (endNs - startNs) / 1e6);
          const attrMap = attrsToMap(sp.attributes);
          const isErr = (sp.status && (sp.status.code === 2 || sp.status.code === 'STATUS_CODE_ERROR'))
            || Number(attrMap['http.status_code'] || attrMap['http.response.status_code'] || 0) >= 500
            || attrMap.error === true;
          services.get(svc).spans += 1;
          spans.push({
            traceId: sp.traceId || '',
            spanId: sp.spanId || '',
            parentSpanId: sp.parentSpanId || '',
            name: sp.name || 'unnamed-span',
            service: svc,
            scope: lib,
            durationMs: durMs,
            isError: isErr,
            statusMsg: (sp.status && sp.status.message) || '',
            attrs: attrMap,
            raw: sp,
          });
        }
      }
    }
    return { format: 'OpenTelemetry OTLP JSON', spans, services: [...services.values()] };
  }

  // 2. Jaeger JSON: { data: [{ traceID, spans: [...], processes: {...} }] }
  if (Array.isArray(data.data) && data.data.some((t) => Array.isArray(t.spans))) {
    const spans = [];
    const services = new Map();
    for (const trace of data.data) {
      const procs = trace.processes || {};
      for (const sp of trace.spans || []) {
        const proc = procs[sp.processID] || {};
        const svc = String(proc.serviceName || 'unknown-service');
        if (!services.has(svc)) services.set(svc, { name: svc, attrs: attrsToMap(proc.tags), spans: 0 });
        services.get(svc).spans += 1;
        const attrMap = attrsToMap(sp.tags);
        const parentRef = Array.isArray(sp.references) ? sp.references.find((r) => r.refType === 'CHILD_OF') : null;
        const durMs = Math.max(0, Number(sp.duration || 0) / 1000);
        const isErr = attrMap.error === true || String(attrMap.error) === 'true' || Number(attrMap['http.status_code'] || 0) >= 500;
        spans.push({
          traceId: sp.traceID || trace.traceID || '',
          spanId: sp.spanID || '',
          parentSpanId: (parentRef && parentRef.spanID) || '',
          name: sp.operationName || 'unnamed-span',
          service: svc,
          scope: sp.processID || 'jaeger',
          durationMs: durMs,
          isError: isErr,
          statusMsg: attrMap['otel.status_description'] || '',
          attrs: attrMap,
          raw: sp,
        });
      }
    }
    return { format: 'Jaeger JSON', spans, services: [...services.values()] };
  }

  // 3. Zipkin v2 JSON: array of spans
  const arr = Array.isArray(data) ? data : (Array.isArray(data.spans) ? data.spans : null);
  if (arr) {
    const spans = [];
    const services = new Map();
    for (const sp of arr) {
      if (!sp || typeof sp !== 'object') continue;
      const svc = String((sp.localEndpoint && sp.localEndpoint.serviceName) || 'unknown-service');
      if (!services.has(svc)) services.set(svc, { name: svc, attrs: sp.localEndpoint || {}, spans: 0 });
      services.get(svc).spans += 1;
      const attrMap = attrsToMap(sp.tags);
      const durMs = Math.max(0, Number(sp.duration || 0) / 1000);
      const isErr = Boolean(attrMap.error) || Number(attrMap['http.status_code'] || 0) >= 500;
      spans.push({
        traceId: sp.traceId || '',
        spanId: sp.id || '',
        parentSpanId: sp.parentId || '',
        name: sp.name || 'unnamed-span',
        service: svc,
        scope: sp.kind || 'zipkin',
        durationMs: durMs,
        isError: isErr,
        statusMsg: String(attrMap.error || ''),
        attrs: attrMap,
        raw: sp,
      });
    }
    return { format: 'Zipkin v2 JSON', spans, services: [...services.values()] };
  }

  throw new Error('Unrecognized trace JSON format. Expected OTLP resourceSpans, Jaeger data[].spans or Zipkin v2 span array.');
}

function parseOtelTrace(input, fileName = 'trace.otlp.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  if (!text.trim()) throw new Error('Empty JSON file.');
  let data;
  try {
    data = JSON.parse(text);
  } catch (e) {
    throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
  }

  const { format, spans, services } = extractSpans(data);
  const spanIds = new Set(spans.map((s) => s.spanId).filter(Boolean));
  const totalDurMs = spans.reduce((acc, s) => acc + s.durationMs, 0);
  const maxDurMs = spans.reduce((acc, s) => Math.max(acc, s.durationMs), 0);

  // Detect N+1 repeated DB or identical child calls
  const opCounts = new Map();
  for (const s of spans) {
    const key = `${s.service}::${s.name}`;
    opCounts.set(key, (opCounts.get(key) || 0) + 1);
  }
  const nPlusOneFlagged = new Set();

  const sortedSpans = spans.slice().sort((a, b) => b.durationMs - a.durationMs);
  const rows = [];
  const hotspots = [];
  const runtime = [];
  const allFindings = [];
  let idx = 0;

  for (const s of sortedSpans) {
    const f = [];
    if (s.isError) {
      f.push({
        severity: 'error',
        rule: 'error-span',
        scope: `${s.service}/${s.name}`,
        message: `Span "${s.name}" in ${s.service} ended in ERROR${s.statusMsg ? `: ${s.statusMsg}` : ''}.`,
      });
    }
    if (s.durationMs >= 2000) {
      f.push({ severity: 'error', rule: 'slow-span', scope: `${s.service}/${s.name}`, message: `Slow span (${fmtMs(s.durationMs)} >= 2.0 s).` });
    } else if (s.durationMs >= 500) {
      f.push({ severity: 'warning', rule: 'slow-span', scope: `${s.service}/${s.name}`, message: `Elevated span latency (${fmtMs(s.durationMs)} >= 500 ms).` });
    }
    if (s.parentSpanId && !spanIds.has(s.parentSpanId)) {
      f.push({ severity: 'warning', rule: 'orphan-span', scope: `${s.service}/${s.name}`, message: `Parent span ${s.parentSpanId} is missing from this trace dump.` });
    }
    const opKey = `${s.service}::${s.name}`;
    if ((opCounts.get(opKey) || 0) >= 5 && !nPlusOneFlagged.has(opKey)) {
      nPlusOneFlagged.add(opKey);
      f.push({
        severity: 'warning',
        rule: 'n-plus-one-span',
        scope: `${s.service}/${s.name}`,
        message: `Operation "${s.name}" repeated ${opCounts.get(opKey)} times in one trace (possible N+1 query or retry loop).`,
      });
    }

    const attrStr = JSON.stringify(s.attrs);
    if (SECRET_RE.test(attrStr) || Object.keys(s.attrs).some((k) => /authorization|api[_-]?key|password|secret/i.test(k) && String(s.attrs[k] || '').length >= 8)) {
      f.push({
        severity: 'error',
        rule: 'embedded-secret',
        scope: `${s.service}/${s.name}`,
        message: `Possible secret, Authorization header or credential found in span attributes of "${s.name}".`,
      });
    }
    if (LOCAL_PATH_RE.test(attrStr)) {
      f.push({
        severity: 'warning',
        rule: 'local-path-leak',
        scope: `${s.service}/${s.name}`,
        message: `Workstation file path detected in span attributes of "${s.name}".`,
      });
    }

    const share = totalDurMs > 0 ? `${((s.durationMs / totalDurMs) * 100).toFixed(1)}%` : '0.0%';
    const row = makeRow({
      index: idx,
      line: idx + 1,
      name: s.name,
      scope: s.service,
      kind: 'hotspot',
      badge: s.isError ? 'ERR' : 'SPAN',
      value: fmtMs(s.durationMs),
      sharePct: share,
      attrs: {
        Service: s.service,
        Operation: s.name,
        Duration: fmtMs(s.durationMs),
        TraceID: s.traceId || 'n/a',
        SpanID: s.spanId || 'n/a',
        ParentID: s.parentSpanId || 'root',
        Status: s.isError ? `ERROR${s.statusMsg ? ` (${s.statusMsg})` : ''}` : 'OK',
        ...Object.fromEntries(Object.entries(s.attrs).slice(0, 10)),
      },
      rawObj: s.raw,
      findings: f,
    });
    rows.push(row);
    hotspots.push(row);
    allFindings.push(...f);
    idx += 1;
  }

  for (const svc of services) {
    const f = [];
    const attrStr = JSON.stringify(svc.attrs);
    if (SECRET_RE.test(attrStr)) {
      f.push({ severity: 'error', rule: 'embedded-secret', scope: `service:${svc.name}`, message: `Possible secret found in resource attributes of ${svc.name}.` });
    }
    if (LOCAL_PATH_RE.test(attrStr)) {
      f.push({ severity: 'warning', rule: 'local-path-leak', scope: `service:${svc.name}`, message: `Workstation path found in resource attributes of ${svc.name}.` });
    }
    const row = makeRow({
      index: idx,
      line: idx + 1,
      name: svc.name,
      scope: 'service.resource',
      kind: 'runtime',
      badge: 'SVC',
      value: `${svc.spans} spans`,
      sharePct: '—',
      attrs: { Service: svc.name, Spans: svc.spans, ...Object.fromEntries(Object.entries(svc.attrs).slice(0, 8)) },
      rawObj: svc,
      findings: f,
    });
    rows.push(row);
    runtime.push(row);
    allFindings.push(...f);
    idx += 1;
  }

  return {
    meta: { format, duration: `max ${fmtMs(maxDurMs)}`, spanCount: spans.length, serviceCount: services.length },
    totalLines: rows.length,
    rows,
    hotspots,
    runtime,
    findings: allFindings,
    stats: {
      rowCount: rows.length,
      hotspotCount: hotspots.length,
      runtimeCount: runtime.length,
      findingErrors: allFindings.filter((x) => x.severity === 'error').length,
      findingWarnings: allFindings.filter((x) => x.severity === 'warning').length,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# OpenTelemetry & Jaeger Trace Offline Audit', ''];
  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName}`);
    lines.push(`- Format: ${parsed.meta.format}`);
    lines.push(`- Spans: ${parsed.stats.hotspotCount} | Services: ${parsed.stats.runtimeCount} | Errors: ${parsed.stats.findingErrors} | Warnings: ${parsed.stats.findingWarnings}`);
    lines.push('');
    if (parsed.findings.length) {
      lines.push('| Severity | Rule | Scope | Message |');
      lines.push('| --- | --- | --- | --- |');
      for (const f of parsed.findings) {
        lines.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
    } else {
      lines.push('No latency or security findings flagged.', '');
    }
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    '# OpenTelemetry Trace Comparison',
    '',
    `- Baseline: \`${leftName}\` (${left.meta.format}, ${left.stats.hotspotCount} spans, ${left.stats.findingErrors} errors)`,
    `- Candidate: \`${rightName}\` (${right.meta.format}, ${right.stats.hotspotCount} spans, ${right.stats.findingErrors} errors)`,
    '',
    '| Span | Service | Baseline | Candidate | Status |',
    '| --- | --- | --- | --- | --- |',
  ];
  const leftMap = new Map(left.hotspots.map((h) => [`${h.scope}::${h.name}`, h]));
  const rightMap = new Map(right.hotspots.map((h) => [`${h.scope}::${h.name}`, h]));
  const keys = new Set([...leftMap.keys(), ...rightMap.keys()]);
  for (const k of keys) {
    const a = leftMap.get(k);
    const b = rightMap.get(k);
    const name = (a || b).name;
    const scope = (a || b).scope;
    const av = a ? a.value : '—';
    const bv = b ? b.value : '—';
    const status = !a ? 'Added' : !b ? 'Removed' : av === bv ? 'Unchanged' : 'Changed';
    lines.push(`| ${name.replace(/\|/g, '\\|')} | ${scope} | ${av} | ${bv} | ${status} |`);
  }
  lines.push('');
  return lines.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const lines = [
    `# OTel Trace Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Total entries: ${parsed.stats.rowCount}`,
    '',
    '| Badge | Name | Service / Scope | Value | Risk |',
    '| --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.badge} | ${r.name.replace(/\|/g, '\\|')} | ${r.scope} | ${String(r.value).replace(/\|/g, '\\|')} | ${r.risk} |`);
  }
  lines.push('');
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['badge,name,scope,value,share,risk,errors,warnings'];
  for (const r of parsed.rows) {
    lines.push([r.badge, r.name, r.scope, r.value, r.sharePct, r.risk, r.errorCount, r.warningCount].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseOtelTrace,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
