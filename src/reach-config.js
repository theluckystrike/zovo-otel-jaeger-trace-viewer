'use strict';
module.exports = {
  prefix: 'zovoOtelTrace',
  triesKey: 'zovoOtelTrace.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditOtelTrace', title: 'Audit OTel or Jaeger trace', command: 'zovoOtelTrace.auditOtelTrace' },
    { id: 'diffOtelTrace', title: 'Compare two OTel traces', command: 'zovoOtelTrace.diffOtelTrace' },
    { id: 'exportOtelTraceInventory', title: 'Export OTel trace inventory', command: 'zovoOtelTrace.exportOtelTraceInventory' },
  ],
};
