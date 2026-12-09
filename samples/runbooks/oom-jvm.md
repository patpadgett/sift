# OOM-killed JVM service

## Symptoms

- Application logs show `OutOfMemoryError: Java heap space` followed by kernel
  `Out of memory: Kill process ... (java)` messages.
- Health checks fail and clients see connection resets or 502s after the kill.
- Container memory usage climbs over minutes before the kill.

## Diagnosis

1. Confirm the OOM kill in the kernel log (`dmesg -T | grep -i "killed process"`, read-only).
2. Compare the JVM max heap and container limit; check for a recent deployment or traffic spike.
3. Inspect GC logs and the heap-usage trend; determine whether the cause is a leak,
   a large cache, or an undersized heap.
4. Capture a heap dump only if forensic evidence is needed and the platform permits it.

## Remediation

- Increase the container/JVM memory limit and/or JVM max heap, leaving headroom for
  metaspace, threads, and off-heap memory.
- Roll back the recent release if the growth correlates with a deploy.
- Restart or replace the instance after draining traffic; do not restart repeatedly
  without fixing the cause.
- Add alerts for OOM kills and sustained heap usage above 85%.

## Escalation

Page platform on-call and the service owner. If the service is customer-facing,
follow the incident process.
