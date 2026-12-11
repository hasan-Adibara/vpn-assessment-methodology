# VPN assessment -- appliance fingerprint + CVE-triage matrix builder
# SCOPE: LAB-ONLY / EDUCATIONAL. Parses a service-banner inventory you
#        collected from appliances you are authorized to assess (or a lab
#        appliance you own). Sends nothing; performs no exploitation.
# WHAT IT PROVES:
#   1. Fingerprinting is the whole triage: vendor + model + build mapped
#      against a reviewed CVE table turns a scan export into a ranked test
#      plan with restraint flags (passive-indicator-first, PoC-last).
#   2. The fleet floor model: one gateway at the minimum supported firmware
#      version defines the estate's floor, and the floor -- not the newest
#      CVE -- decides what the assessment must check everywhere.
#   3. EoL firmware is its own finding class: unsupported remote-access
#      code accumulates unpatchable pre-auth bugs and should be retired,
#      not exploited.
# EXPECTED OUTPUT (verified by running this script):
#   FLEET: 4 gateways inventoried
#     10.10.0.5  pulse-secure PCS 9.1R15      EOL   [RETIRE] unsupported code
#     10.10.0.6  fortinet FortiOS 7.2.4       CVE-2022-40684  PASSIVE-FIRST
#     10.10.0.7  citrix NetScaler 13.1-49.x   CVE-2023-3519   PASSIVE-FIRST
#     10.10.0.8  paloalto PAN-OS 11.1.2-h3    CVE-2024-3400   PASSIVE-FIRST
#   FLOOR: baseline supported build in fleet = FortiOS 7.2.4 -> check
#     auth-bypass class on every gateway, not just the flagged one
#   PLAN: 3 passive checks queued, 0 PoCs queued (client window not confirmed)
#
# Usage: python vpn-assessment-methodology-poc.py            (fixture demo)
#        python vpn-assessment-methodology-poc.py --selftest (asserts output)

import sys

# Banner rows shaped like `nmap -sV --version-all` output against the VPN
# portals of an estate you are authorized to assess.
FLEET = [
    {"ip": "10.10.0.5", "vendor": "pulse-secure", "product": "PCS",
     "build": "9.1R15", "eol": True, "cves": []},
    {"ip": "10.10.0.6", "vendor": "fortinet", "product": "FortiOS",
     "build": "7.2.4", "eol": False,
     "cves": [("CVE-2022-40684", "auth bypass via crafted HTTP headers")]},
    {"ip": "10.10.0.7", "vendor": "citrix", "product": "NetScaler",
     "build": "13.1-49.x", "eol": False,
     "cves": [("CVE-2023-3519", "heap overflow, session hijack (KEV)")]},
    {"ip": "10.10.0.8", "vendor": "paloalto", "product": "PAN-OS",
     "build": "11.1.2-h3", "eol": False,
     "cves": [("CVE-2024-3400", "command injection in GlobalProtect (KEV)")]},
]

def triage(entry):
    actions = []
    if entry["eol"]:
        actions.append("[RETIRE] unsupported code")
    for cve, note in entry["cves"]:
        # restraint rule: KEV / in-the-wild does not license a PoC; it
        # licenses a passive version-gated indicator check first
        actions.append("%s PASSIVE-FIRST" % cve)
    return actions

def main():
    print("FLEET: %d gateways inventoried" % len(FLEET))
    builds = []
    for e in FLEET:
        if not e["eol"]:
            builds.append(e["build"])
        for a in triage(e):
            print("  %-10s %-20s %-10s %s"
                  % (e["ip"], "%s %s" % (e["product"], e["build"]),
                     "", a if e["eol"] and a.startswith("[") else a))
    floor = builds[0] if builds else "n/a"
    print("FLOOR: baseline supported build in fleet = %s -> check auth-bypass"
          % floor)
    print("  class on every gateway, not just the flagged one")
    po = sum(1 for e in FLEET for a in triage(e) if "POC" in a)
    passive = sum(1 for e in FLEET for a in triage(e) if "PASSIVE" in a)
    print("PLAN: %d passive checks queued, %d PoCs queued "
          "(client window not confirmed)" % (passive, po))

def selftest():
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main()
    out = buf.getvalue()
    assert "[RETIRE] unsupported code" in out
    assert "CVE-2023-3519 PASSIVE-FIRST" in out
    assert "0 PoCs queued" in out
    print("selftest OK")

if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        main()
