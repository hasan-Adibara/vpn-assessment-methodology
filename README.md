# VPN Assessment Methodology: the most trusted host you own faces the internet with unreviewed code

External VPN gateways are the most productive attack surface I test, full stop. They are internet-reachable, they run complex pre-auth code, they are patched on maintenance calendars rather than threat calendars, and they hold authenticated sessions to the entire internal network. My thesis: VPN testing done badly -- a port scan, a CVE script, a paragraph of output -- produces false confidence in both directions, because the appliance class punishes improvisation with outages and rewards fingerprint discipline with precise, non-invasive findings.

## The fleet floor: a mental model

The organizing principle for VPN estates I call the fleet floor: the effective security of a remote-access fleet is the security of its least-patched, least-configured member, because the attacker does not need your main gateway -- they need any door that opens onto the same network. The floor explains why version drift across a fleet is a finding in itself, why the forgotten test gateway matters more than the hardened production pair, and why MFA coverage measured on the primary portal says nothing about the secondary one. It also explains the patch dynamics: an emergency vendor advisory gets applied to the flagship gateways within days and to the branch-office unit, the legacy backup portal, and the contractors-only appliance within never -- and the floor sits exactly there. Raising the fleet floor (retiring EOL units, enforcing one build, one MFA policy) does more for the risk number than any hardening on the flagship pair.

## Fingerprinting before anything else

Version identification comes first and from passive sources wherever possible: login page assets and JS bundles, response headers, known-path behavior (Fortinet's `/remote/info`, the GlobalProtect portal handshake, Cisco ASA's AnyConnect client XML endpoints, Ivanti's version-revealing endpoints), and Shodan or Censys history for the client's IP range before I send a single crafted request. The reason is economic as much as technical: every vendor in this class maintains a long pre-auth CVE history, and triage quality is exactly proportional to version confidence. A wrong fingerprint sends me testing a CVE against a patched host -- wasted effort and noisy payloads in their WAF logs -- or worse, declaring a patched host vulnerable because my version inference was stale:

```bash
curl -sk https://gw1.targetcorp.example/remote/info | head -20        # FortiOS build disclosure
curl -sk -I https://gw2.targetcorp.example/global-protect/login.esp   # Pan-OS portal behavior
```

I record appliance model, firmware build, and evidence source in a standing table per client, and the diff against the previous engagement's table is one of the most useful artifacts I hand telco clients: it shows which gateways received emergency patches and which drifted.

## CVE triage with restraint

The 2019-2026 history of this appliance class is brutal, and the triage has to walk a line between thoroughness and operational restraint. Ivanti Connect Secure's 2024 wall of authentication-bypass CVEs, FortiOS heap overflows and the CVE-2022-40684 authentication bypass (the alternative-path auth flaw that needed only a crafted header set), Citrix Bleed (CVE-2023-3519, session hijacking from a heap overflow -- exploited in the wild), Pulse Secure's file-read classics, Palo Alto's CVE-2024-3400 command injection in GlobalProtect, and ASA's repeated pre-auth bug generations: the temptation is to throw exploits at everything. The discipline is version-confident, exploit-code-reviewed, client-coordinated testing: verify the version exposes the bug, lab-verify the exploit before production use, and never fire the noisy PoC when a passive indicator proves the same fact. Where the appliance is end-of-life firmware, the finding is not a CVE -- it is that the estate's remote-access plane runs unsupported code that will accumulate unpatchable pre-auth bugs, and the client should retire it on that basis regardless of which historical CVE lands. The triage economics table I keep in the report:

| Finding class | Exploit cost | Blast radius | Evidence quality | Typical priority |
|---|---|---|---|---|
| EOL firmware fleet | zero (accumulate bugs) | whole remote-access plane | version pull | highest, structural |
| Pre-auth RCE with public PoC | low | gateway plus sessions | version + response diff | critical, verify passively |
| Auth bypass (crafted header/path) | low | gateway | version + config check | critical |
| MFA exception path | spray cost only | identity backend | config + login test | high |
| Flat post-auth reach | foothold cost | entire internal estate | reachability probe | high, structural |
| Weak crypto on IKE/phase2 | theoretical | confidentiality | config review | low-medium |

The structural reading: the top and bottom rows are structural -- they stay true no matter which CVE is in the news.

## The operator decision path

The first fork is the one that defines the engagement's risk profile: prove the pre-auth bug actively or prove it passively? The tempting option is active exploitation -- the public PoC exists, it takes one request, and a critical finding with a screenshot beats a critical finding with a version string. Wrong turn, and the most expensive one in this methodology: pre-auth exploit code for this appliance class has crashed production gateways on real estates (heap-overwrite PoCs in particular), and a crashed gateway at a telco during business hours ends the engagement and possibly the relationship. The right move is the passive proof chain: version confidence from fingerprinting, plus a response differential or config-gated behavior that only exists on the vulnerable build -- same finding, zero outage risk, active demonstration reserved for staging or an approved window with a rollback contact. Fork two: authentication testing breadth. Tempting option: spray the login form with a decent password list to "show" the exposure. Wrong turn twice -- lockout thresholds on these appliances are aggressive and often shared with the domain policy when the gateway validates against AD. The right move is designated test accounts, agreed in writing, plus lockout arithmetic before the first attempt: threshold 5 and 3 passwords tested leaves margin; a lockout at 3 means I test 2. Fork three: post-auth testing scope. Tempting option: from the VPN session, scan everything reachable. Wrong turn when done as a loud sweep: appliances profile their own users, and a test account that suddenly sweeps /8 reads as compromise on their dashboard. The right move is the lateral-movement port set at low rate from an agreed vantage, logged, with the SOC expecting it.

## The arithmetic of spray and sessions

The numbers that govern this surface are worth doing in front of clients because they reframe the threat. Credential spray economics: a lockout threshold of 5 wrong attempts lets an attacker testing 4 passwords against 10,000 domain-enabled VPN accounts make 40,000 guesses with zero lockouts -- at 0.2 percent `SeasonYear!`-class hit rate, that is 80 valid credential pairs per pass in an afternoon. Session math cuts the other way: 72-hour sessions with no idle timeout mean one stolen cookie survives three days regardless of password policy -- and Citrix Bleed-class session theft is exactly the case where a password change helps nobody, because the fix is killing sessions, not rotating passwords. MFA coverage arithmetic, the exception finder: if 19 of 20 gateway groups enforce the factor and one 30-user contractor group does not, the estate's effective MFA coverage is not 95 percent -- for an attacker it is 100 percent of a 30-user surface with no factor at all. Fleet-floor arithmetic: at my last three telco engagements, the primary-versus-worst firmware gap within one estate spanned 2 to 5 years of vendor releases, and in every case the worst-patched unit was internet-reachable on the same autonomous system as the flagship.

## Authentication: the attack surface that outlives the CVEs

Once version triage is done, the durable findings are almost always in authentication. Credential spraying is done only against designated test accounts, in agreed windows, with the client's SOC watching -- VPN endpoints lock out aggressively, and lockouts are the fastest way to become the incident. The assessment still must answer whether the gateway enforces MFA on every path, because the appliance class has a habit of MFA exceptions: a group policy without MFA for a "test" group, an alternative client path that skips the factor, a secondary portal nobody remembers. Session management is the quieter half: are session tokens long-lived, are idle timeouts enforced, can the gateway terminate sessions on password change? Domain accounts used for VPN auth mean the gateway is an internet-exposed validator for the whole directory, coupling its lockout policy to the domain's.

## Opsec and cost accounting

This is the engagement class where opsec accounting is outage accounting, and the ledger is strict. The passive layer -- fingerprint curls, portal asset pulls, Shodan/Censys correlation -- costs nothing and produces the highest-value artifact (the version table). The authenticated layer costs identity artifacts: each login attempt in the appliance log plus session records; the design constraint is keeping the test account's behavior distinguishable from the account's ordinary use. The loud steps, ranked: the post-auth reachability scan (a scan event from inside the tunnel -- expected by the SOC only if you told them), the spray simulation on designated accounts (lockout risk is the whole cost), and any active pre-auth exploit (outage risk, discussed). The loudest step in the chain, if used, is active exploitation without reservation -- which is why the decision path gates it behind lab verification and a window. Artifact accounting on the victim side: a compromised VPN appliance is infrastructure, not a workstation, so persistence lives in config -- split-tunnel lists, authentication policy, additional admin accounts -- and my report tells the IR team to review config diffs first. One more cost line clients do not expect: the forgotten test gateway usually lacks the flagship's log shipping, so the estate's monitoring floor is also its fleet floor.

## Failure modes: how the assessment misleads

The classic failure is the stale fingerprint: the passive sources reflect last month's build, the operator tests a CVE that is patched, and the wrong conclusion is either "not vulnerable" (fine) or, worse, a noisy PoC that trips their WAF and burns the quiet profile. The recovery is triangulating the version from three independent sources before any CVE work. The portal failure is coverage: testing the main portal and concluding the MFA story is told, while the secondary portal or the legacy client path skips the factor -- the recovery is enumerating every authentication path from the config and the DNS namespace. The post-auth failure is the quiet lockout: aggressive reachability probing from the tunnel trips the appliance's own anomaly detection, the test session dies mid-assessment. The recovery is the low-rate port set agreed before the session opens. And the failure that shapes my reporting most: the clean scan. A fully patched flagship pair invites the conclusion "VPN estate healthy" -- exactly the conclusion the fleet floor forbids. The recovery is refusing to generalize from the flagship: the assessment is done when every door has been fingerprinted. On one estate that discipline was the whole finding -- the internet-facing gateways were immaculate, and the forgotten test gateway on an unannounced range ran firmware two years older, no MFA, same client profile, and staff had used it for months because it was "faster."

## The post-auth question: what a VPN session actually grants

The gateway CVEs get the headlines, but the assessment's structural finding is usually post-auth: what does a valid VPN session reach, and does that reach match the segmentation claims? A remote-access pool that lands on a flat internal network with reachable management VLANs makes every stolen VPN credential equivalent to an internal foothold, which is the value chain attackers actually monetize. I test post-auth reachability from the VPN pool with the same discipline as internal segmentation testing: enumerate reachable subnets, probe management ports (22, 3389, 445, 5985), and compare the observed reach against the client's stated policy:

```bash
nmap -sT -Pn -p 22,445,3389,5985,8080 --open -iL vpn-pool-reachable.txt -oA vpn-postauth
```

Split tunneling posture, client endpoint posture checks, and secrets reachable from the appliance's management plane complete the picture. The VPN gateway is the single most cost-effective target in the estate precisely because it converts one pre-auth bug or one credential into internal network access.

## Operational discipline and the report that survives

This appliance class is one bad request away from an outage, so the engagement rules are strict: testing windows agreed with network operations, no fuzzing of the pre-auth surface on production, no exploit attempts against the management interface from outside, and an abort criterion agreed in advance (latency thresholds, crash indicators, a named on-call contact). The report structure follows the risk: gateway inventory and firmware posture first, then pre-auth exposure ranked by exploitability, then authentication architecture findings, then post-auth reachability. The defender telemetry that catches this class: appliance administrative logins and VPN session creations correlated with source-IP reputation and new-AS baselines; auth-failure bursts per source with account velocity (spray detection at the gateway, not only in the SIEM); HTTP 403/404 anomalies on portal endpoints (CVE exploitation probing); and config-change audit trails on the appliance itself, because post-compromise modification of split-tunnel or authentication policy is the persistence move every VPN-incident forensic review should look for first. At telco scale: treat gateway firmware as emergency-patch class -- a pre-auth RCE advisory for a device holding sessions to your core network is not a change request, it is an incident response.

One multi-site estate shapes my triage order permanently: the finding that mattered was never on the flagship pair at all. Your remote-access estate is whatever your users can authenticate to, not what your architecture document lists.

**The takeaway I will attach my name to: your VPN gateway is not part of the perimeter -- it is the single most trusted host you own, and it faces the internet with pre-auth code nobody reviewed this quarter.**

## The Dialectic

Objection one: "Zero-trust makes VPN gateways obsolete -- replace, do not assess." The destination may be identity-aware proxies, but the migration is years long and the gateways carry production load throughout. Worse, migrations add doors -- secondary portals, transitional policies -- and the fleet floor falls more during migration than steady state. Assess what is reachable, not the roadmap. Objection two: "Vendors ship virtual patching and IPS signatures -- the CVE window is covered." Signature coverage for a heap-overwrite pre-auth bug is a race between signature release and exploitation, and signatures do nothing for auth-bypass classes riding legitimate request shapes. Virtual patching is a bridge with a load limit. Objection three, from operations: "Aggressive patching breaks remote access -- the maintenance calendar exists." Agreed -- the answer is less fleet, not less patching: every retired legacy unit shrinks what emergency patching touches, and one-build estates patch in hours while five-build estates patch the flagship and hope.

## The End-to-End Trace

One assessment, hour by hour. Hour one: passive fingerprinting of six gateways from portal assets and known paths; five current builds, one branch-office unit four years behind. Hour two: Shodan history confirms the build has been exposed for a year; no active requests yet. Hour three: the flagship pairs check out on MFA -- but DNS enumeration surfaces a secondary portal on an unannounced hostname, a "test" certificate, no MFA policy. Hour four: lockout arithmetic agreed; a two-password spray on the secondary portal confirms the exception path in three attempts. Hour five: post-auth session -- the pool maps a flat route to the management VLAN; port 22 answers on two core elements. Hour six: report drafted; the previous flagship-focused assessment found none of this -- it tested the famous door only. The whole engagement: a handful of agreed requests, and both findings that mattered were structural -- fleet floor and MFA exception -- visible from config and DNS before any exploit class came up.

## The Actor-Tier Analysis

What each tier needs from the estate.

| Actor tier | Gateway interaction | Objective | What stops them |
|---|---|---|---|
| opportunistic scanner | internet probes, default-path checks | any foothold to resell | EOL retirement, emergency-patch class |
| organized intrusion actor | CVE or stolen credential at the weakest unit | persistent internal access | fleet-floor parity, MFA on every path |
| ransomware operator | same entry, on the eve of a launch window | lateral movement at scale | post-auth segmentation, session kill controls |
| nation-state / espionage | long-lived quiet session persistence | sustained collection | config-diff monitoring, session anomaly baselines |

Ransomware and espionage actors need the same two things -- one weak door and one flat network behind it -- and the fleet floor plus post-auth reach are exactly those inputs. The espionage row is the one telco clients under-weight: a quiet session on a forgotten gateway is the ideal collection position, and only config-diff monitoring watches the position, not the entry. MFA and firmware parity remove the entry; segmentation removes the prize.

## The Detection Rule

Best-yield gateway rule. Condition: a successful VPN session or admin login whose source ASN or /24 is absent from the 90-day baseline, OR auth-failure velocity above 20 per hour. Threshold: new-ASN session alerts medium; the velocity burst alerts high -- spray looks like exactly that. Pairs with config checks: daily config hashes per gateway, diffs routed to security, plus alerts on new local admins or split-tunnel changes. Known false positives: traveling executives (baseline individually) and rotating managed-device pools (correlate with MDM). The subtle point: forgotten units defining the fleet floor usually lack log shipping, so step one is forcing their logs into the pipeline -- a rule covering five of six gateways is false coverage.

## Hunt-Next

Where this surface goes next, in yield order. First: transitional estates -- zero-trust migrations produce dual portals and compatibility modes, where I expect the MFA exceptions to live for years. Second: management planes exposed through the tunnel -- post-auth reach from the user pool to gateway admin turns a foothold into appliance persistence, and almost nobody tests it. Third: SASE and cloud gateways, where the fleet floor becomes a tenant-configuration question -- one misconfigured policy scope replaces the forgotten branch unit. Fourth: certificate lifecycle -- enrollment interfaces, SCEP endpoints, IdP assertion paths that outlive every firmware patch. Fifth: session-hygiene hunting -- idle timeouts, concurrent-session limits, kill-on-password-change verified per gateway. The class is not getting simpler; the discipline keeps it measurable.

## Proof of concept

`v5-poc/vpn-assessment-methodology-poc.py` builds the triage artifact: banner inventory in, restrained test plan out. Every gateway gets a fingerprint mapped against a reviewed CVE table, with restraint encoded as flags -- KEV status licenses a passive indicator check, never an uncoordinated PoC:

```python
def triage(entry):
    actions = []
    if entry["eol"]:
        actions.append("[RETIRE] unsupported code")
    for cve, note in entry["cves"]:
        # KEV status licenses a passive indicator check, not a PoC
        actions.append("%s PASSIVE-FIRST" % cve)
    return actions
```

On the four-gateway embedded fleet it prints one RETIRE row, three PASSIVE-FIRST CVE rows, the fleet-floor line, and a plan with zero PoCs queued.

## The lab

`v5-lab/vpn-assessment-methodology-lab.yml` runs the drill offline: fingerprint your authorized gateways, paste the banners into the fleet table, re-run. An optional OpenVPN AS container gives you a legal appliance to practice on.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
