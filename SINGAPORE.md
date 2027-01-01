# Singapore: from public reports to packet evidence

Selected Singapore incidents and campaigns, January 2025–December 2026. Published accounts only; no malware, live probes or victim captures. Controls below are defensive judgments, not guarantees. Sections may overlap. **No packet pattern here identifies an actor.**

## Why the rise is not one story

CSA reported on 13 November 2026 that since September, monthly incident reports averaged three times the January–August level. It described opportunistic exploitation and supplier compromise rather than one coordinated campaign targeting Singapore.[3] Separately, 284,300 infected infrastructure detections in 2025 reflected improved detection as well as persistent malicious activity.[13] That is not a count of breached companies. A targeted infrastructure intrusion calls for a different response than exposed API credentials or consumer fraud.

## 1. UNC3886: telecommunications infrastructure

**Known.** Disclosed in July 2025 and detailed on 9 February 2026. M1, SIMBA Telecom, Singtel and StarHub were targeted; not every reported action is attributed to every operator. A firewall zero-day bypassed a perimeter control in one instance, with limited technical data taken. Rootkits hid persistent access in another. Authorities reported no evidence then of customer-record theft or service disruption.[1]

**Limits.** The joint release does not name the local CVE, rootkit family or network indicators.[1] In separate global research from June 2024, Mandiant described REPTILE and VIRTUALPIE, and listed `8[.]222[.]218[.]20` and `8[.]222[.]216[.]144` among campaign indicators.[4] These are historical cloud IPs, **not confirmed local IOCs**. Use only for retrospective review with historical ownership checks; never auto-block or contact them.

**Defend.** Patching a then-unknown flaw was not a reliable barrier. Isolate management paths, restrict outbound routes from appliances, retain off-device logs and compare against a known-good configuration. `edge_admin` finds initial SSH attempts from a designated edge address. Escalate a new peer only after checking change windows, device roles and management logs. A SYN is not a login. `historical_peer` is a separate low-confidence pivot, not proof of intrusion.

## 2. Breach investigations involving ARTEX

**Known.** On 27 December 2026 SPF and CSA identified use of agentic frameworks, particularly ARTEX, in Singapore breaches. Publicly exposed secrets, misconfiguration and inadequate protection of internet-facing applications and APIs provided opportunities. CyberStrikeAI and Cairn are examples in the advisory, not confirmed here for a specific victim.[2][9] ARTEX is a framework, not a malware family. No victim-level mapping or reliable ARTEX wire fingerprint is given.[9]

**Defend.** Revoke exposed keys rather than only deleting them from code. Enforce object-level authorization, short-lived scoped credentials and phishing-resistant administrator MFA. MFA does not fix broken API authorization. Use `api_ingress` to locate connection starts to a designated API. In gateway logs correlate repeated denials followed by successes and unusually many distinct objects per identity with response volume. Check scheduled exports. TLS hides paths and identities; connection reuse can hide most requests from SYN counts.

## 3. Healthcare systems: separate the known impact from the theory

**Known.** On 12 November 2026 MOH reported unauthorized access involving the Agency for Integrated Care’s Advance Care Planning system, Alliance Medinet, Doctor Anywhere, Fullerton Health, Minmed and Dementia Singapore’s CARA app. MOH reported no interruption of patient care and no known unauthorized access to patient health records at that point.[10] The statement does not establish initial access, a malware family, indicators or a link to ARTEX. No specific preventive control can be proven from this disclosure.

**Defend.** Separate service identities, enforce least privilege, audit bulk reads and restrict application egress. `clinical_egress` selects new TCP handshakes toward port 443 from a designated server. Check first-seen destinations against vendor changes and application access logs. An ordinary service update can look identical; normal outbound traffic does not exclude records accessed through an existing session. Keep patient data out of shared investigations.

## 4. Android payment scams

**Known.** On 17 April 2025 SPF reported at least 128 cases since February and at least S$2.4 million lost. Fake payment problems led victims from social ads and WhatsApp to credential entry and malicious APK installation. Remote access exposed SMS codes; some victims were asked to disable Play Protect.[11] The bulletin provides no family name or stable network IOC. Do not label these cases with a specific banking trojan.

**Defend.** Managed installation policies and retaining Play Protect reduce sideloading risk. Independently confirm payments and use bank transaction controls. `device_dns` selects conventional UDP DNS from a designated handset. Correlate a new domain after an unapproved install with mobile-management logs and unexpected remote-control permissions. Ordinary updates generate similar traffic; encrypted DNS and cellular traffic may be invisible. Packet analysis cannot establish OTP theft.

## 5. Consumer devices enrolled in a global botnet

**Known.** In a 2025 operation, over 2,700 infected devices in Singapore, including routers, were identified in a global botnet capable of supporting DDoS.[12] This is not evidence every device launched an attack. CSA cites weak configurations and unpatched firmware as broader risks, not a proven entry route for each device.[13] The cited notice does not name the botnet, malware or command servers.[12]

**Defend.** Replace unsupported routers, patch supported ones, turn off unnecessary remote administration and separate IoT networks. `router_syn` selects outbound SYNs without ACK. Compare distinct peers per minute against the same device’s ordinary range, separating router-originated traffic from translated client sessions. Check updates, legitimate discovery and retries before escalating. This misses UDP floods.

## Reproduce the packet checks

[Six display filters](native/triage.json) are working candidate selectors, **not automatic alerts**. Except for the historical peer list, addresses are documentation placeholders; substitute a known authorized asset on a trusted local capture. No live capture required. Paste a value into the filter bar or use the CLI:

```powershell
.\hemaframe-cli.exe demo.pcap --analyze "ip.src == 192.0.2.14 and tcp.flags.syn == 1 and tcp.flags.ack == 0"
```

Expect frame 3. Inspect its fields and bytes. Compare equivalent windows from the same vantage point; tuple churn can reflect a changed client port. New peers, fan-out, time windows and log correlation above require analyst work or external telemetry. There is no bundled IOC updater or automated attribution.

For a local agent use `filter_frames` (first 64 IDs plus total), then `frame_evidence`. Development builds add `headerRanges` for checking addresses and ports locally; the map does not return their values. A hit warrants corroboration, not containment by itself. Run `python native/triage_test.py CLI TSHARK` for synthetic positive and negative frame IDs. This verifies predicate semantics, not real-world detection rates.

## Sources

[1] https://www.csa.gov.sg/news-events/press-releases/largest-multi-agency-cyber-operation-mounted-to-counter-threat-posed-by-advanced-persistent-threat--apt--actor-unc3886-to-singapore-s-telecommunications-sector
[2] https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-021
[3] https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-017
[4] https://cloud.google.com/blog/topics/threat-intelligence/uncovering-unc3886-espionage-operations
[9] https://www.police.gov.sg/media-hub/news/2026/12/20261227_joint_advisory_by_the_singapore_police_force_spf_and_the_cyber_security_agency_of_singapore_csa_on_investigations_into_the_cyberattacks_in_singapore_including_the_use_of_agentic_offensive_frameworks_such_as_artex
[10] https://www.moh.gov.sg/newsroom/statement-on-recent-cybersecurity-incidents-in-healthcare-sector
[11] https://www.police.gov.sg/media-hub/news/2025/04/20250417_police_advisory_on_the_prevalence_of_malware_scams_affecting_android_users
[12] https://www.csa.gov.sg/news-events/press-releases/government-to-raise-cybersecurity-labelling-requirements-for-residential-routers
[13] https://www.csa.gov.sg/news-events/press-releases/csa-s-initiatives-to-strengthen-singapore-s-cyber-defences-amid-an-ai-driven-threat-landscape
