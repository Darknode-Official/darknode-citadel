# CITADEL

SOC operations center with log analysis, detection engineering, and alert triage for security training.

Part of [Darknode](https://darknode.ai)'s team training.

## Features

CITADEL is a browser-based Security Operations Center (SOC) simulator built entirely in vanilla JavaScript. It teaches SOC analyst workflows, log analysis, and detection engineering through interactive scenarios. All logs, alerts and metrics are built-in sample data; it does not connect to a real log source.

### 8 Operations Tabs

- **SOC Dashboard** -- Alert feed, severity heatmap (24h grid), MTTD/MTTR gauges, analyst workload board
- **Log Explorer** -- Multi-format log viewer (syslog, JSON, CEF, LEEF, Windows Event, access logs) with search and filtering
- **Correlation Engine** -- 8 example event chains (IF event A + event B within a time window THEN alert) and a rule builder that runs your rule against the sample logs and saves it in the browser
- **Detection Rules** -- 40 detection rules, 15 of them with Sigma YAML, Splunk SPL, and Elastic KQL versions. The rule builder tests a search against the sample logs, saves it and exports it as Sigma. It understands `field=value` with `*`, `!=`, `<`, `>`, `NOT`, `OR`, `| stats count by` and `| where count >`
- **Alert Triage** -- Full workflow: New, Investigating, Escalated, Resolved with evidence collection and notes
- **Threat Hunt** -- Hypothesis workspace with 12 pre-built hunt queries and finding bookmarks
- **Compliance** -- Sample scoring against NIST CSF 2.0, CIS Controls v8, and SOC 2 Type II
- **Metrics** -- SOC KPIs, alert volume trends, false positive rates, analyst performance, shift handoff reports

### Key Capabilities

- 201 sample log entries across 6 formats for realistic analysis practice
- 15 Sigma rules with full YAML syntax and matching Splunk SPL and Elastic KQL queries
- 8 correlation rules with multi-event conditions and time windows
- 30 alerts with 4-state triage workflow and interactive status transitions
- MITRE ATT&CK coverage matrix with 14 tactics and 70 techniques
- 8 incident response playbooks with ordered steps
- 10-source log ingestion pipeline view with sample EPS figures
- Inline CSS that follows the host page's theme variables
- ES module with `renderCitadel(container)` and `cleanupCitadel()` exports
- Zero external dependencies

## Usage

CITADEL is designed to run inside the Darknode web platform. It can also be imported as a standalone ES module:

```js
import { renderCitadel, cleanupCitadel } from './citadel.js';
renderCitadel(document.getElementById('app'));
```

## Tests

```bash
node test/rules.test.mjs
```

## License

MIT -- see [LICENSE](LICENSE) for details.

---

Built by [Darknode](https://darknode.ai)
