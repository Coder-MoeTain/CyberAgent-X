# High-availability and distributed deployment architecture

## Current supported topology

The current release is a single-node API service backed by a local SQLite database. It has Prometheus metrics, process liveness, database readiness, restart policy, and a hardened container profile. It is **not horizontally scalable or highly available**. Do not mount the same SQLite database file into multiple API replicas or place a multi-replica load balancer in front of this build.

## Target production topology

```text
Analysts / collectors
        |
  WAF / API Gateway
  TLS + OIDC + rate limits
        |
   Load Balancer
     /       \
 API Node A  API Node B
     \       /
  PostgreSQL HA cluster
  (managed primary + standby)
        |
  Redis / durable queue
        |
  Object storage (evidence, exports)
        |
  Prometheus -> Grafana
  OpenTelemetry -> Log store
```

Recommended production services:
- Two or more stateless API replicas behind a health-aware load balancer.
- Managed PostgreSQL with automated backups, point-in-time recovery, tested failover, and connection pooling.
- Durable queue/stream for telemetry ingestion and replay, with bounded backpressure and dead-letter handling.
- S3-compatible object storage for large evidence artifacts, server-side encryption, versioning/object lock, and signed manifests.
- Centralized Prometheus/Grafana and structured log/trace collection.
- OIDC identity provider with MFA, group-to-role mapping, short-lived access tokens, and key rotation.
- Network segmentation between collector ingress, API, database, queue, and management planes.

## Implementation gaps

The current code still uses SQLite-specific SQL and a single-process connection manager. PostgreSQL storage abstraction/migrations, distributed queue workers, object-storage evidence backend, leader/failover orchestration, distributed rate limiting, and multi-replica integration tests are not implemented. These must be delivered and validated before claiming HA. This document is a target design, not proof of a deployed HA system.

## Operational acceptance tests

Before production sign-off, demonstrate:
1. API node loss without losing accepted telemetry.
2. Database failover with measured RPO/RTO.
3. Queue replay and duplicate-safe processing after worker restart.
4. Evidence integrity verification after object-store replication.
5. Load-balancer removal of unhealthy nodes.
6. Metrics and alert delivery during partial dependency outages.
7. Restore and disaster-recovery drills from off-site encrypted backups.
