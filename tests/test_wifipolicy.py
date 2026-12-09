import json
import os

import pytest

from wifipolicy import cli

DATA = os.path.join(os.path.dirname(__file__), "data")


def policy(tmp_path, **over):
    pol = json.loads(json.dumps(cli.EXAMPLE))
    pol["networks"] = {"CORP-WIFI": {"security": ["wpa2-enterprise", "wpa3-enterprise"], "pmf": "required", "bands": ["5", "6"],
                                     "bssids": ["02:00:00:00:8a:*"]},
                       "CORP-5G": {"security": ["wpa3-sae"], "pmf": "required"}}
    pol["forbidden_ssids"] = ["*CORP*"]
    pol.update(over)
    p = tmp_path / "pol.json"
    p.write_text(json.dumps(pol))
    return str(p)


def run(tmp_path, *argv):
    out = tmp_path / "r.json"
    assert cli.main(list(argv) + ["--pcap", os.path.join(DATA, "wifi_lab.pcap"), "-o", str(out), "-q"]) == 0
    return json.loads(out.read_text())


def by(r):
    d = {}
    for f in r["findings"]:
        d.setdefault(f["check"], []).append(f)
    return d


def test_lab_policy(tmp_path):
    r = run(tmp_path, "--policy", policy(tmp_path))
    f = by(r)
    rogue = f["policy-unauthorized-ap"]
    assert [x["evidence"]["bssid"] for x in rogue] == ["02:00:00:00:8f:00"] and rogue[0]["severity"] == "high"
    sec = {x["evidence"]["bssid"]: x["severity"] for x in f["policy-security"]}
    assert sec["02:00:00:00:8a:00"] == "high"
    assert "02:00:00:00:94:00" not in sec                               # CORP-5G is WPA3-SAE as required
    assert any(x["evidence"]["bssid"] == "02:00:00:00:8a:00" for x in f["policy-pmf"])
    assert {x["evidence"]["ssid"] for x in f["policy-forbidden-ssid"]} == {"CORP-EAP", "CORP-TRANS"}
    assert f["policy-wep"][0]["evidence"]["ssid"] == "OLD-WEP"
    assert f["policy-tkip"][0]["evidence"]["ssid"] == "LEGACY-TKIP"
    assert f["policy-wps"][0]["evidence"]["ssid"] == "PRINTER-SETUP"
    owe = [x for x in f["policy-open"] if x["evidence"]["ssid"] == "GUEST-OWE"]
    assert owe and owe[0]["severity"] == "low"
    rows = {x["bssid"]: x for x in r["results"]}
    assert rows["02:00:00:00:94:00"]["verdict"] == "ok" and rows["02:00:00:00:8f:00"]["verdict"] == "VIOLATION"


def test_not_seen_and_unknown(tmp_path):
    pol = policy(tmp_path, report_unknown=True, forbidden_ssids=[])
    p = json.loads(open(pol).read())
    p["networks"]["IOT"] = {"security": ["wpa2-psk"]}
    open(pol, "w").write(json.dumps(p))
    f = by(run(tmp_path, "--policy", pol))
    assert [x["host"] for x in f["policy-not-seen"]] == ["IOT"]
    assert "GUEST" in {x["evidence"]["ssid"] for x in f["policy-unknown-ssid"]}


def test_allow_rules(tmp_path):
    pol = policy(tmp_path, rules={"allow_open": True, "allow_wep": True, "allow_wps": True, "allow_tkip": True}, forbidden_ssids=[])
    f = by(run(tmp_path, "--policy", pol))
    assert not {"policy-wep", "policy-tkip", "policy-wps"} & set(f)
    assert not [x for x in f.get("policy-open", [])]


@pytest.mark.parametrize("sec,fam", [
    (dict(wep=True), "wep"), (dict(open=True), "open"), (dict(owe=True), "owe"), (dict(psk=True, wpa2=True), "wpa2-psk"),
    (dict(psk=True, wpa1=True, wpa2=False), "wpa-psk"), (dict(psk=True, sae=True, transition=True, wpa2=True), "wpa3-transition"),
    (dict(sae=True, wpa2=True), "wpa3-sae"), (dict(enterprise=True, wpa2=True, pmf="optional"), "wpa2-enterprise"),
    (dict(enterprise=True, wpa2=True, pmf="required"), "wpa3-enterprise"),
    (dict(enterprise=True, wpa2=True, pmf="required", akm=["802.1X-SuiteB-192"]), "wpa3-enterprise-192"),
])
def test_family(sec, fam):
    base = dict(wep=False, open=False, owe=False, enterprise=False, psk=False, sae=False, transition=False, wpa1=False, wpa2=False,
                pmf="off", akm=[])
    base.update(sec)
    assert cli.family(base) == fam


def test_example_and_errors(tmp_path, capsys):
    assert cli.main(["--example-policy"]) == 0
    assert "networks" in json.loads(capsys.readouterr().out)
    with pytest.raises(SystemExit):
        cli.main(["--pcap", os.path.join(DATA, "wifi_lab.pcap"), "-q"])
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"networks": {"X": {"security": ["wpa9"]}}}))
    with pytest.raises(SystemExit):
        cli.main(["--policy", str(bad), "--pcap", os.path.join(DATA, "wifi_lab.pcap"), "-q"])
    bad.write_text("{")
    with pytest.raises(SystemExit):
        cli.main(["--policy", str(bad), "--pcap", os.path.join(DATA, "wifi_lab.pcap"), "-q"])
