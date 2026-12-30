# Agent contracts

All agents operate on validated, supplied evidence. They must not independently access networks or execute code.

| Agent | Input | Output | Failure behavior |
|---|---|---|---|
| Intake | FindingInput list | Normalized finding list | Reject malformed input |
| Threat Intel | One normalized finding | Contextual mapping list | Empty mapping for unsupported CWE |
| Risk | One normalized finding | Numeric score and level | Reject unknown severity |
| Response | One normalized finding | Defensive recommendations | Generic safe guidance |
| Reporting | Enriched findings | Severity counts | Return zero counts for empty input |

## Extension contract
Future agents should be pure functions where possible, use typed Pydantic contracts, have time/resource bounds, and emit structured audit events. Agent output is untrusted until schema-validated. No agent may expand the approved scope.
