# Risk scoring

The current baseline score is deterministic and intentionally simple:

`score = severity_weight × confidence`

Severity weights:
- Critical: 10.0
- High: 8.0
- Medium: 5.0
- Low: 2.5
- Info: 1.0

Confidence is normalized to 0.0–1.0. The resulting score is grouped as:
- 9.0–10.0: Critical
- 7.0–8.99: High
- 4.0–6.99: Medium
- 1.5–3.99: Low
- Below 1.5: Info

This is a triage heuristic, not CVSS and not a calibrated probability of exploitation. It does not include asset criticality, exposure, compensating controls, exploit maturity, or business impact. Do not use it as the sole basis for production risk acceptance. Future versions should evaluate a documented scoring model against a labeled dataset.
