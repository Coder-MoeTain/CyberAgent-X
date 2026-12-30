# Synthetic lifecycle simulation

## What it does
The simulator processes a JSON list of synthetic telemetry events. It does not launch processes, send HTTP requests, exploit vulnerabilities, or interact with a real target. It is intended for testing alert handling, correlation, reporting, and analyst workflows.

## Supported event categories
| Event type | Stage label | Contextual ATT&CK reference |
|---|---|---|
| auth_failure_burst | Initial Access | T1110 |
| suspicious_process_launch | Execution | T1059 |
| privilege_change | Privilege Escalation | T1098 |
| sensitive_file_access | Collection | T1005 |
| large_outbound_transfer | Exfiltration | T1041 |
| security_control_disabled | Defense Evasion | T1562 |

These are simulation labels only. A stage/technique association is not proof that the behavior occurred or that an ATT&CK technique was successfully used.

## Run from CLI
```bash
cyberagent-x simulate --input examples/lab-scenario.json --output reports/lab-simulation.json --database reports/lab.sqlite --authorized
```

## Run from API
Send the same scenario JSON to `POST /api/v1/simulations`. The scope must have `authorized=true` and `mode=isolated_lab`.

## Correlation
Events are grouped by actor and asset. A correlated chain is reported when at least three distinct stage labels occur for the same pair. This is a basic research heuristic, not a production detection rule.

## Limits
- Maximum 200 events per scenario.
- Only the predefined event types are accepted.
- Scenario input is data, not executable instructions.
- Review correlation output and confidence manually.
