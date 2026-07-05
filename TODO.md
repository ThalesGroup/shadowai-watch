# TODO — deferred work

## Extra host details in the heartbeat body

The dashboard's `/api/ingest/heartbeat` accepts only `{"host_id": ...}` today.
When the server schema is extended, add a new `HostDetails.collect()` helper
(in `shadowai_watch/export/host_info.py`) that returns:

- `os_name`, `os_version`, `os_id`, `pretty_name` — from `/etc/os-release`
- `kernel_release`, `kernel_version`, `arch` — from `os.uname()`
- `primary_user` — `pwd.getpwuid(os.getuid()).pw_name`
- `timezone` — `time.strftime("%z")` (and `time.tzname`)
- `boot_time_utc` — derived from `time.clock_gettime(time.CLOCK_BOOTTIME)`
- `local_ips` — non-loopback IPv4/IPv6 addresses via
  `socket.getaddrinfo(socket.gethostname(), None)`; fall back to a
  UDP-connect trick for the primary outbound IP if that only returns
  loopback

Keep this **out of the envelope `host` block** — every audit line already
carries the block and per-field bytes multiply by event volume. Embed the
dict verbatim in the heartbeat body under `host_details`.

Coordinate with the dashboard team on the accepted schema before shipping.

## Forward-DNS enrichment on `network_connection`

`SniSniffer` (`shadowai_watch/discovery/sni_sniffer.py`) already parses UDP:53
answers into a rolling `_observed_dns` cache (`ip -> qname`, capped at 4096).
Today `NetworkMonitor` only calls `_reverse_dns()`, which for cloud IPs
returns generic PTRs (e.g. `ec2-3-227-129-226.compute-1.amazonaws.com`).

Expose the SNI DNS cache to `NetworkMonitor` and add a `resolved_domain`
field to `network_connection` events when a matching answer is in the cache
(the forward DNS name the process actually resolved before connecting).
Same `CAP_NET_RAW` requirement as SNI — degrade gracefully to absent field
when unavailable.
