# AIVA-KS database schema

PostgreSQL 15+ with TimescaleDB is the durable store. Apply migrations with
`alembic upgrade head` using `AIVA_MIGRATION_DATABASE_URL` (a schema owner).
The API uses `AIVA_DATABASE_URL` with the restricted application role. On a new
Compose volume, `database/schema/002_app_role.sh` creates that role before the
API starts. Existing volumes need the role created once with equivalent grants.

## Stored data

- `telemetry_events`: JSON event payloads in a Timescale hypertable, retained for
  90 days. Its composite unique key includes the partition time, as Timescale
  requires. `telemetry_event_ids` is a separate ordinary table with a globally
  unique `event_id`; it is the cross-time deduplication authority and is pruned
  by ingestion on the same 90-day horizon.
- `graph_snapshots`: latest graph and state snapshot per host; old snapshots are
  removed as new ones are committed. The API restores this snapshot at startup.
- `case_records`, `response_action_records`: case state and pending/decided action
  state, including approval identity and result labels.
- `audit_entries`: append-only hash chain. A dedicated lock row is selected
  `FOR UPDATE` in the same transaction that appends the next record. The runtime
  role is neither table owner nor granted UPDATE/DELETE/TRUNCATE on audit rows;
  a trigger also rejects UPDATE/DELETE. Only the schema migration role can
  alter tables or disable triggers. The verifier recomputes the chain from
  stored payloads.
- `token_revocations`, `websocket_tickets`, `rate_limit_state`: shared auth,
  single-use ticket, and throttle state across API workers.

## Audit backup and restore

Use an encrypted custom-format database dump and retain its checksum separately:

```sh
pg_dump --format=custom --table=public.audit_entries "$AIVA_MIGRATION_DATABASE_URL" > audit.dump
sha256sum audit.dump > audit.dump.sha256
```

Restore to a controlled database with `pg_restore --data-only --table=audit_entries`
after the schema migration, then run the application's audit verification endpoint
or `PostgresStore.audit_integrity()` before accepting the restored chain. Preserve
the entire table in sequence order; partial exports cannot verify from genesis.
Keep backup access separate from the API role because restore requires elevated
database privileges.

If audit records must eventually be archived, first verify the complete chain,
then write a signed checkpoint containing the final sequence number and record
hash to independently controlled immutable storage. Archive only complete
sequence ranges. Verification of the retained suffix must start from that
checkpoint hash, and restore procedures must verify both the checkpoint
signature and retained suffix. No audit, action, or case retention job is enabled.

Use `alembic downgrade -1` only on a disposable environment: the Phase 4 downgrade
drops these durable tables. Production rollback should use a tested database
backup and a forward migration.

## Response executor boundary

Run `python -m chronos.response.executor_daemon` as a separate OS account (the
Compose service is available with `--profile response-executor`). The web API
submits only an approved action ID over the configured local Unix socket. The
socket group must include the API account. Compose drops all executor capabilities
then adds `CAP_KILL` for pidfd signaling and `CAP_SYS_PTRACE` for `/proc/<pid>/exe`
inspection across UIDs. It shares the host PID namespace so host PIDs resolve to
the same processes seen by the API. `CAP_SYS_PTRACE` broadens process inspection
and must stay confined to this executor account; the API drops all capabilities.
Host LSM/Yama policy can still block checks, in which case identity verification
must fail closed. Dry-run is
enabled by default; verify it remains enabled before starting the profile.
When explicitly enabling host actions, grant only the executor account the
required Linux `CAP_KILL` capability for pidfd signaling and write access to the
configured quarantine directory. Do not grant these capabilities to the API
process. File quarantine also needs rename access to the source filesystem and
quarantine directory; cross-filesystem moves may fail safely.

The executor has persistent action/audit database access so it can validate an
approved ID and record its result. Production deployments should provision a
dedicated executor DB role limited to selecting/updating `response_action_records`
and inserting `audit_entries`.
