# Sentinel security roadmap

## Research basis

Sentinel is a local Windows monitoring and response helper. It should report what the operating system exposes, make explicit user actions reliable and reversible, and show uncertainty where the platform cannot provide evidence. It should not claim to be a full endpoint detection and response (EDR) product.

The research points to these design constraints:

- Windows IP Helper exposes TCP endpoint tables and UDP listener tables, including owner PIDs. A local socket inventory is useful, but it is a snapshot and does not provide packet contents or all transient traffic. [GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable), [GetExtendedUdpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable), [UDP owner-PID table](https://learn.microsoft.com/en-us/windows/win32/api/udpmib/ns-udpmib-mib_udptable_owner_pid)
- Windows Defender Firewall and Windows Filtering Platform are the supported enforcement path. A custom WFP callout/driver would add kernel-mode servicing, signing, and failure risk that is not justified for this desktop app. [Windows Firewall tools](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/tools), [Windows Filtering Platform](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page)
- NIST CSF 2.0 treats Identify, Protect, Detect, Respond, and Recover as connected capabilities. For Sentinel, this translates to inventory and coverage first, safe rule changes second, useful alert records, and recovery through clear removal/export paths. [NIST CSF 2.0](https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf)
- CISA recommends useful, tamper-aware logs, behavior context, least privilege, and alert noise reduction. Sentinel should preserve a local action trail and should not turn weak IP or process heuristics into automatic verdicts. [CISA LOTL joint guidance](https://www.cisa.gov/sites/default/files/2025-03/Joint-Guidance-Identifying-and-Mitigating-LOTL508.pdf)
- Microsoft Defender's supported command-line tool can run scans, but it requires elevation for several operations and may return nonzero results for detections or scan errors. Sentinel should report those outcomes accurately rather than treating command launch as success. [MpCmdRun guidance](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)

## Feature selection

### Implemented in this research pass

1. **TCP and UDP listener inventory.** The collector now includes UDP sockets, associates them with owner processes where Windows provides that attribution, identifies new exposed UDP binds after the initial baseline, and shows them in the Listeners view.
2. **Protocol-specific port blocks.** Users can block or unblock an inbound TCP or UDP port from its listener row. Port Shield can also apply its existing high-confidence exposed-listener policy to UDP. TCP and UDP rules are tracked separately so removal targets the correct Sentinel-owned rule.
3. **Honest coverage.** The coverage message now says that TCP connections and TCP/UDP listeners are sampled, while UDP peers, packet contents, and some ownership remain outside the inventory.
4. **Shared domain types.** Process, connection, alert, transport, network-status, and snapshot types now live in `src/domain.rs`, separate from the collector and UI. This creates a stable seam for moving sampling, policy, and platform actions into their own modules in later passes.

### Next features, in priority order

1. **Reliable action history and export:** record action time, scope, result, and failure reason in a bounded local audit log; add an export and clear-history path. Keep secrets and command lines out of the log.
2. **Firewall reconciliation:** after adding/removing a rule, query Windows Firewall for the Sentinel-owned rule and show pending, confirmed, partial, or failed status. Never mark a local managed list as authoritative when OS verification fails.
3. **Structured alert review:** persist alert timestamps in UTC, stable event IDs, evidence, and dismissal state; group repeated observations and let the user filter by severity, process, and time.
4. **Security posture checks:** query Windows Security Center for registered antivirus/firewall providers and report the active provider distinctly from Microsoft Defender. Do not infer product health from a missing Defender service alone. [Windows Security Center](https://learn.microsoft.com/en-us/windows/security/operating-system-security/system-security/windows-defender-security-center/windows-defender-security-center)
5. **Optional threat intelligence:** only add a named, maintained, licensed source with freshness and provenance, explicit opt-in for public-IP lookups, and no automatic block based on a feed or AI alone. Keep “unknown” distinct from “clean.”
6. **Recovery and support:** export a diagnostic bundle with coverage, app version, action outcomes, and redacted system state; include a one-click route to open Windows Firewall and Windows Security settings.

## Proposed application structure

Keep OS access behind narrow adapters and keep user-facing state explicit:

```text
src/
  app/              app state, commands, and lifecycle
  ui/               pages and reusable widgets
  domain/           endpoint, process, alert, rule, and action types
  collectors/       TCP/UDP inventory, traffic counters, posture sampling
  policy/           local heuristic rules and alert deduplication
  platform/windows/ firewall, Defender, VPN, process termination, elevation
  storage/          bounded audit log, settings, managed rule records
  integrations/     opt-in AI and future reputation providers
```

The current `monitor.rs` combines collection, policy evaluation, alerting, and containment, while `main.rs` combines most pages with app command handling. Refactor in small stages: define shared domain types first, move collection and policy into separate modules, move platform commands behind result-returning services, then split the UI by page. Keep Windows operations asynchronous from the UI and represent their state as `Pending`, `Succeeded`, `Partial`, or `Failed`.

## Limits

UDP inventory reports local binds, not remote UDP peers. The one-second sampler can miss short-lived sockets. Firewall enforcement depends on Windows Firewall being active, policy allowing local rules, and the user granting elevation. This work does not add packet capture, a kernel driver, an antivirus engine, or a threat feed.
