# TLS certificate expiry causing 502s

## Symptoms

- Reverse-proxy error log shows `upstream SSL certificate verify error:
  (60: certificate has expired)` or `SSL_do_handshake() failed`.
- The proxy returns 502 Bad Gateway; clients see intermittent or total failures
  for one upstream. Other upstreams may be unaffected.

## Diagnosis

1. Check the upstream certificate expiry with `openssl s_client` or the proxy's
   certificate status (read-only).
2. Confirm which upstream/port and certificate chain is expired; check the
   certificate `notAfter`.
3. Compare clock sync; verify the proxy is not using a stale cached certificate.
4. Review whether renewal automation ran and where the certificate is deployed.

## Remediation

- Renew or replace the certificate on the origin and any intermediate that serves it.
- Reload or restart the proxy or update its trust bundle as appropriate, preserving connections.
- Validate the new chain from outside the proxy and confirm successful handshakes.
- Add expiry monitoring at 21 and 7 days, plus a synthetic check.

## Escalation

Engage the certificate/platform owner. If multiple upstreams are affected, treat
this as a broader certificate incident.
