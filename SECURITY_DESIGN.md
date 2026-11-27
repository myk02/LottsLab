# Sentinel network-risk design

## What the current build can actually observe

Sentinel polls Windows TCP and UDP socket tables once per second. It associates established TCP peers and TCP/UDP listeners with process IDs where the OS provides an owner. UDP is shown as local listeners only; remote UDP peers are not available from this inventory. This is a snapshot, not a packet capture: it does not inspect TLS payloads, see every transient socket between polls, or reliably identify the owner of every protected/system socket. A missing process owner is shown as unavailable rather than guessed.

Local process, traffic-rate, and socket sampling continue offline. AI advice requires internet access, an enabled OpenRouter key, and available provider quota. When opted in, the current AI request includes up to 12 active TCP peer IP:port records, process names, selected flagged metadata, aggregate traffic rates, and TCP/UDP listener counts. Requests are throttled and capped for the session. Public IPs are therefore disclosed to OpenRouter on those requests; packet contents, PIDs, and executable paths are excluded. The OpenRouter key is encrypted with Windows DPAPI for the current user and stored in that user's roaming application data directory, outside versioned executable folders; replacing the encrypted file uses an atomic Windows file move.

## Risk classification algorithm

The AI is an explanation layer, not an IP reputation database and not an enforcement authority. IP-only classification is not reliable: cloud, CDN, hosting, VPN, and shared service addresses can serve both benign and harmful customers. The LLM must not claim an address is malicious or safe without current, attributable evidence. Sentinel currently labels a process green as **no local heuristic matched**, not as certified safe. Existing amber/red findings are behavior heuristics such as a shell with a live socket, a networked process in a temporary/download path, selected dual-use utilities, and selected unusual destination ports.

A production IP-risk pipeline should score each observed flow using these independent, time-stamped signals:

1. **Address scope:** loopback/private/link-local/multicast/reserved versus globally routable. Scope is context only; a private address is not inherently safe or malicious.
2. **Reputation evidence:** exact IP match against a maintained, licensed, documented threat feed. Retain feed name, confidence, first/last seen, and expiry. Do not treat a broad hosting ASN or stale list entry as an exact malicious verdict.
3. **Flow context:** owning executable path and publisher/hash where available, parent-child ancestry, new or rare destination, port/protocol, signing status, and connection timing. Use explicit coverage labels where OS permissions hide attribution.
4. **Decision:** combine corroborated reputation with local behavior into `Confirmed feed match`, `Suspicious behavior`, or `No indicator observed`. Keep `Unknown` distinct from clean. A model can summarize the evidence and suggest verification; it cannot upgrade unknown data to confirmed malicious.
5. **Enforcement:** do not auto-block based on an LLM response. Present the evidence and a scoped Windows Defender Firewall action for explicit confirmation, record the Sentinel-owned rule, and provide a clear removal path. Avoid blocking broad shared infrastructure from one weak signal.

Threat feeds need a secure updater with source allowlisting, TLS validation, size/schema limits, atomic cache replacement, update age/failure state, and a documented license. Live IP lookups also disclose the queried address to a third party. No threat-intelligence feed or live reputation lookup is currently integrated; until one is selected and configured, public IP reputation remains unknown.

## Alerts and notifications

Current alerts are generated locally by the heuristic rules. New alerts use a Windows alert sound, request taskbar attention, appear in a short-lived in-app banner, and remain in the alert list/log. Sound is rate-limited to avoid repeated beeps during an alert burst. Windows notification-center toasts are a separate integration: Microsoft requires a Start-menu shortcut carrying an AppUserModelID for desktop toast delivery. The current notification implementation does not claim to provide those toast notifications.

## Reverse-shell guard and hardening

Sentinel's guard is a deterministic, local rule set; AI is never involved in enforcement. It flags a shell-like process (cmd, PowerShell, script hosts, netcat/socat, and similar dual-use tools) that holds a live outbound TCP connection, listens on all interfaces, runs from a temp/download folder, was spawned by an Office, browser, or chat app, or carries command-line tokens such as encoded PowerShell, in-memory download/execution, raw TCP socket code, `/dev/tcp`, or netcat execution. These are behavior hints, not malware verdicts, and can produce false positives.

When the guard is enabled, a high-confidence finding causes Sentinel to immediately terminate the offending process tree (using `taskkill /F /PID <pid> /T` with a `sysinfo` fallback, which works for user-session processes even without administrator rights). When Sentinel also runs elevated, it adds Windows Firewall block rules for the observed peer IP and, when corroborated for non-system binaries, the offending executable. Actions are recorded in the alert log and in the Sentinel-managed rule lists, shown in the Windows security tab, and can be removed there. Sentinel never blocks or terminates based on AI output. Without administrator rights, Sentinel still stops user-session reverse-shell processes while firewall rule creation remains paused until elevated.

The explicit **Harden Windows protections** action enables Windows Firewall on all profiles with an inbound-block default, requests Defender real-time, behavior, script, network, and PUA protections, and enables Attack Surface Reduction rules for Office, script, email, PDF, and obfuscated-script behavior. ASR can affect legitimate macros and scripts. Tamper protection or a third-party antivirus can reject parts of that request; the result is reported rather than hidden. Neither the guard nor hardening is a complete antivirus or a guarantee of protection.

## VPN and traffic protection

Sentinel reads Windows VPN profiles and their reported connection state, and can ask the Windows RAS client to connect or disconnect a selected profile. If no profile exists, the overview opens Windows VPN settings. A provider endpoint and its authentication configuration must be supplied by the user or provider; Sentinel does not invent an endpoint or create a VPN service. The displayed connected state does not verify full-tunnel routing or a kill switch. Verify those settings with the VPN provider. A VPN does not inspect malware or replace Windows Firewall or Defender. Windows Filtering Platform and Windows Defender Firewall are the appropriate Windows enforcement layers; a custom kernel callout/driver requires a separate, signed, serviced driver project and security review.

## Research sources

- [Windows Firewall overview](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/): Windows Firewall can filter by app/service, IP, protocol, and port; its default outbound policy allows traffic unless a block rule matches.
- [Windows Filtering Platform overview](https://learn.microsoft.com/en-us/windows/win32/fwp/about-windows-filtering-platform): WFP is the OS filtering architecture and supports stateful application-level policy; it is not itself a preconfigured firewall product.
- [Windows ALE layers](https://learn.microsoft.com/en-us/windows/win32/fwp/application-layer-enforcement--ale-): ALE authorizes connection creation and can filter by normalized application identity.
- [Windows VPN connection types](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/vpn/vpn-connection-type): Windows VPN is a client-to-server tunnel using configured VPN protocols.
- [Windows desktop toast requirements](https://learn.microsoft.com/en-us/windows/win32/shell/enable-desktop-toast-with-appusermodelid): desktop toasts require a valid Start-menu shortcut with an AppUserModelID.
- [Windows process termination guidance](https://learn.microsoft.com/en-us/windows/win32/procthread/terminating-a-process): force termination can bypass cleanup and corrupt process state.
