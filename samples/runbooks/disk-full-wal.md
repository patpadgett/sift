# Disk full: PostgreSQL WAL write failures and connection refusals

## Symptoms

- PostgreSQL logs `could not write to file ...: No space left on device` and WAL
  write failures.
- `df` shows the data filesystem at 100%; inode usage may also be exhausted.
- Applications see connection refusals or timeouts; checkpoints may stall.

## Diagnosis

1. Check filesystem and inode usage for the data, WAL, and log filesystems.
2. Identify large files and directories (WAL segments, base backups, logs) and
   whether a failed backup filled the volume.
3. Confirm PostgreSQL is still accepting connections; check `pg_stat_activity`
   and replication status if available.
4. Review disk-growth trends and retention policies.

## Remediation

- Free space safely (remove obsolete backups or logs according to policy) or
  expand the volume.
- If WAL cannot be archived, follow the recovery runbook; do not delete active
  WAL required for crash recovery.
- Restart PostgreSQL after space is available and validate recovery, connections,
  and checkpoint completion.
- Add capacity and inode alerts with a lower threshold and retention automation.

## Escalation

Escalate to the database/platform on-call. If the database is unavailable, follow
the customer-impact incident process.
