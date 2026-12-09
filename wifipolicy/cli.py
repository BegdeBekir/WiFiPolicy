"""WiFiPolicy — checks the wireless networks in the air against the organisation's written Wi-Fi policy.

The other Wi-Fi tools judge networks against best practice; this one judges them against *your* rules. A small JSON
policy names the managed networks and what each must look like — allowed security (e.g. only WPA3-Enterprise), PMF,
bands, hidden or not, WPS, the access points (BSSIDs / prefixes) allowed to announce it — plus global rules (no open or
WEP network, SSIDs that must never appear). WiFiPolicy listens (or reads a pcap) and reports every deviation:
a managed SSID announced by an unknown access point, a site still on WPA2-PSK, PMF off on one floor, WPS left on.
Listening only — nothing is sent. ``wifipolicy --example-policy`` prints a starting policy."""
from __future__ import annotations

import asyncio
import fnmatch
import json
import sys

from . import __version__
from . import _core as core
from . import _wifi as wifi
from . import _wificap as cap

COLUMNS = [("ssid", "SSID"), ("bssid", "BSSID"), ("band", "BAND"), ("security", "SECURITY"), ("pmf", "PMF"), ("managed", "MANAGED"),
           ("verdict", "VERDICT"), ("detail", "DEVIATIONS")]
RANK = {"open": 0, "wep": 0, "wpa-psk": 1, "owe": 1, "wpa2-psk": 2, "wpa3-transition": 2, "wpa3-sae": 3, "wpa2-enterprise": 3,
        "wpa3-enterprise": 4, "wpa3-enterprise-192": 5}
PMF_RANK = {"off": 0, "optional": 1, "required": 2}
EXAMPLE = {
    "networks": {
        "CORP": {"security": ["wpa3-enterprise", "wpa2-enterprise"], "pmf": "required", "bands": ["5", "6"],
                 "bssids": ["00:11:22:*"], "hidden": False},
        "GUEST": {"security": ["owe", "wpa3-sae"], "pmf": "optional"},
        "IOT": {"security": ["wpa2-psk", "wpa3-transition", "wpa3-sae"], "bands": ["2.4"]},
    },
    "rules": {"allow_open": False, "allow_wep": False, "allow_wps": False, "allow_tkip": False, "min_pmf": "optional"},
    "forbidden_ssids": ["*CORP*", "Free*WiFi*"],
    "report_unknown": False,
}


def family(s: dict) -> str:
    if s["wep"]:
        return "wep"
    if s["open"]:
        return "open"
    if s["owe"]:
        return "owe"
    if s["enterprise"]:
        if "802.1X-SuiteB-192" in s["akm"]:
            return "wpa3-enterprise-192"
        if s["pmf"] == "required" and s["wpa2"] and not s["wpa1"]:
            return "wpa3-enterprise"
        return "wpa2-enterprise"
    if s["transition"]:
        return "wpa3-transition"
    if s["sae"]:
        return "wpa3-sae"
    if s["psk"]:
        return "wpa2-psk" if s["wpa2"] else "wpa-psk"
    return "other"


def load_policy(path: str) -> dict:
    try:
        with open(path, encoding="utf-8") as fh:
            pol = json.load(fh)
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read policy %s: %s" % (path, e))
    if not isinstance(pol, dict) or not isinstance(pol.get("networks", {}), dict):
        raise core.TargetError("policy must be a JSON object with a 'networks' object")
    for name, n in pol.get("networks", {}).items():
        bad = [x for x in n.get("security", []) if x not in RANK]
        if bad:
            raise core.TargetError("policy network %s: unknown security %s (use %s)" % (name, ", ".join(bad), ", ".join(RANK)))
        if n.get("pmf", "off") not in PMF_RANK:
            raise core.TargetError("policy network %s: pmf must be off, optional or required" % name)
    pol.setdefault("rules", {})
    return pol


def bssid_ok(bssid: str, allowed: list) -> bool:
    return any(fnmatch.fnmatchcase(bssid.lower(), a.lower()) for a in allowed)


def check(b: dict, pol: dict) -> list:
    """-> [(check, title, severity, detail, fix)] for one access point."""
    s, ssid = b["security"], b["ssid"]
    fam = family(s)
    rules = pol["rules"]
    managed = pol["networks"].get(ssid) if ssid else None
    out = []
    if s["open"] and not s["owe"] and not rules.get("allow_open", False) and not (managed and "open" in managed.get("security", [])):
        if b["ie"].get("owe_transition"):
            out.append(("policy-open", "Open side of OWE transition network '%s'" % (ssid or "<hidden>"), "low",
                        "Legacy clients join this open BSS unencrypted; OWE clients move to the encrypted twin. The policy forbids "
                        "open networks.", "Drop the open side once clients support OWE."))
        else:
            out.append(("policy-open", "Open network '%s' (not allowed)" % (ssid or "<hidden>"), "high", "The policy forbids open networks.",
                        "Remove the network or move it to OWE / WPA3."))
    if s["wep"] and not rules.get("allow_wep", False):
        out.append(("policy-wep", "WEP network '%s' (not allowed)" % (ssid or "<hidden>"), "high", "The policy forbids WEP.", "Retire it."))
    if ("TKIP" in s["pairwise"] or s["group"] == "TKIP") and not rules.get("allow_tkip", False):
        out.append(("policy-tkip", "'%s' allows TKIP (not allowed)" % ssid, "medium", "Cipher %s / group %s." % (",".join(s["pairwise"]), s["group"]),
                    "Allow CCMP only."))
    wps = b.get("wps")
    if wps and not (managed or {}).get("wps", rules.get("allow_wps", False)):
        out.append(("policy-wps", "WPS enabled on '%s' (not allowed)" % (ssid or b["bssid"]), "medium", "The access point announces WPS.",
                    "Turn WPS off."))
    for pat in pol.get("forbidden_ssids", []):
        if ssid and fnmatch.fnmatch(ssid.lower(), pat.lower()) and not managed:
            out.append(("policy-forbidden-ssid", "Forbidden network name '%s' (matches %s)" % (ssid, pat), "high",
                        "This name is reserved / forbidden by the policy — a look-alike of a corporate network or an unauthorised "
                        "hotspot.", "Locate the access point (signal %s dBm, channel %s) and remove it." % (b.get("signal"), b.get("channel"))))
            break
    if managed is not None:
        allowed = managed.get("security", [])
        if allowed and fam not in allowed:
            weaker = RANK.get(fam, 0) < min(RANK[a] for a in allowed)
            out.append(("policy-security", "'%s' on %s uses %s, policy allows %s" % (ssid, b["bssid"], fam, "/".join(allowed)),
                        "high" if weaker else "low", "Announced security: %s (%s)." % (s["label"], ",".join(s["akm"])),
                        "Configure the SSID with the security the policy requires."))
        need_pmf = managed.get("pmf", rules.get("min_pmf", "off"))
        if not s["open"] and PMF_RANK.get(s["pmf"], 0) < PMF_RANK[need_pmf]:
            out.append(("policy-pmf", "'%s' on %s has PMF %s, policy requires %s" % (ssid, b["bssid"], s["pmf"], need_pmf), "medium",
                        "Management frame protection below the policy level.", "Set PMF to %s." % need_pmf))
        bands = managed.get("bands")
        if bands and b["band"] not in bands:
            out.append(("policy-band", "'%s' announced on %s GHz (%s), policy allows %s" % (ssid, b["band"], b["bssid"], "/".join(bands)), "low",
                        "Channel %s." % b["channel"], "Remove the SSID from that band's radio profile."))
        if "hidden" in managed and bool(managed["hidden"]) != bool(b["hidden"]):
            out.append(("policy-hidden", "'%s' is %s, policy says %s" % (ssid, "hidden" if b["hidden"] else "broadcast",
                                                                       "hidden" if managed["hidden"] else "broadcast"), "low",
                        "BSSID %s." % b["bssid"], "Align the SSID broadcast setting."))
        if managed.get("bssids") and not bssid_ok(b["bssid"], managed["bssids"]):
            out.append(("policy-unauthorized-ap", "'%s' announced by an access point outside the policy: %s" % (ssid, b["bssid"]), "high",
                        "The BSSID is not in the allowed list (%s) — a rogue / evil-twin access point or an unregistered one. "
                        "Signal %s dBm on channel %s, security %s." % (", ".join(managed["bssids"]), b.get("signal"), b["channel"], s["label"]),
                        "Locate it (RogueAPDetect / signal walk); register it or remove it."))
    elif pol.get("report_unknown") and ssid:
        out.append(("policy-unknown-ssid", "Network '%s' is not in the policy" % ssid, "info", "BSSID %s, %s." % (b["bssid"], s["label"]),
                    "Add it to the policy or identify its owner."))
    return out


async def run(args) -> int:
    if args.example_policy:
        sys.stdout.write(json.dumps(EXAMPLE, indent=2) + "\n")
        return 0
    if not args.policy:
        raise core.TargetError("give the policy with --policy FILE (see --example-policy)")
    pol = load_policy(args.policy)
    try:
        frames, where = await asyncio.to_thread(cap.gather, args, "wifipolicy", core)
    except cap.CaptureError as e:
        raise core.TargetError(str(e))
    except (OSError, ValueError) as e:
        raise core.TargetError("cannot read %s: %s" % (args.pcap, e))
    bss = {k: b for k, b in wifi.bss_table(frames).items() if wifi.selected(b, args.ssid)}
    report = core.Report("wifipolicy", __version__, targets=len(bss))
    seen = set()
    for b in sorted(bss.values(), key=lambda b: ((b["ssid"] or "~").lower(), b["bssid"])):
        dev = check(b, pol)
        seen.add(b["ssid"])
        for c, title, sev, detail, fix in dev:
            report.findings.append(core.Finding(wifi.label(b), None, c, title, sev, detail,
                                                {"ssid": b["ssid"], "bssid": b["bssid"], "security": family(b["security"]),
                                                 "pmf": b["security"]["pmf"], "band": b["band"], "channel": b["channel"]}, fix))
        report.results.append({"ssid": b["ssid"] or "<hidden>", "bssid": b["bssid"], "band": b["band"], "security": family(b["security"]),
                               "pmf": b["security"]["pmf"], "managed": "yes" if b["ssid"] in pol["networks"] else "",
                               "verdict": "ok" if not dev else "VIOLATION" if any(d[2] in ("high", "critical") for d in dev) else "deviation",
                               "detail": "; ".join(d[0].replace("policy-", "") for d in dev)})
    for name in pol["networks"]:
        if name not in seen and (not args.ssid or name in args.ssid):
            report.findings.append(core.Finding(name, None, "policy-not-seen", "Managed network '%s' was not seen" % name, "info",
                                                "No access point announced it during the capture (%s): out of range, hidden "
                                                "without probe responses, or switched off." % where, {"ssid": name},
                                                "Capture longer / closer, or check the controller."))
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("wifipolicy", "Checks the wireless networks in range against your Wi-Fi policy (JSON): allowed security per "
                         "SSID, PMF, bands, hidden, WPS, allowed access points, forbidden names, no open / WEP / TKIP. Listening only.",
                         __version__,
                         epilog="examples:\n  wifipolicy --example-policy > policy.json\n"
                                "  sudo wifipolicy --policy policy.json --monitor wlan0 --duration 120\n"
                                "  wifipolicy --policy policy.json --pcap floor2.pcap -o policy.md")
    g = p.add_argument_group("policy")
    g.add_argument("--policy", metavar="FILE", help="the policy (JSON)")
    g.add_argument("--example-policy", action="store_true", help="print an example policy and exit")
    cap.add_capture_args(p, duration=60)
    p.set_defaults(no_targets_ok=True)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
