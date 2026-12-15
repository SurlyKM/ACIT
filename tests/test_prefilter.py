"""Offline tests for the headline pre-filter.  python tests/test_prefilter.py"""
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from pipeline.prefilter import PreFilter

CFG = yaml.safe_load(open(Path(__file__).resolve().parent.parent / "config" / "sources.yaml"))
ALIASES = {k.lower(): v.lower() for k, v in CFG["aliases"].items()}
PF = PreFilter(CFG["prefilter"], ALIASES, 21)
INCIDENTS = [
    {"organisation": "Woolworths Group", "keys": ["woolworths"], "disclosed_date": "2026-12-04"},
    {"organisation": "National Australia Bank", "keys": ["national australia bank"], "disclosed_date": "2026-12-09"},
    {"organisation": "Coles", "keys": ["coles"], "disclosed_date": "2026-11-16"},
    {"organisation": "Bunnings", "keys": ["bunnings"], "disclosed_date": "2026-12-10"},
    {"organisation": "Monash IVF", "keys": ["monash ivf"], "disclosed_date": "2026-12-04"},
    {"organisation": "Icon Oncology Group", "keys": ["icon oncology"], "disclosed_date": "2026-12-04"},
]


def d(title, day="2026-12-10", **kw):
    return PF.decide({"title": title, "snippet": "", "published": day, "kind": "article", **kw}, INCIDENTS)[0]


CASES = [
    ("How to protect yourself after the Woolworths breach", "skip"),
    ("Scam alert: fake Australia Post texts doing the rounds", "skip"),
    ("Wesfarmers shares edge higher in quiet trade", "model"),          # alias of tracked Bunnings, no incident word
    ("Woolworths shares edge higher in quiet trade", "model"),          # tracked org, no incident word: model decides
    ("Woolworths hackers list customer data on dark web forum", "model"),  # dark web = timeline milestone
    ("NAB outage leaves customers stranded", "attach"),                 # alias nab -> national australia bank
    ("Woolworths confirms 14 million customers affected", "model"),     # number + 'confirms'
    ("After Woolworths, Coles hit by cyber attack", "model"),           # two tracked orgs: ambiguous
    ("Boost Juice warns customers of data breach", "model"),            # new organisation, first report
    ("Endeavour shares fall after cyber incident", "model"),            # market story that IS a first report
    ("Woolworths declines to comment on hack", "attach"),
    ("After Woolworths, Kmart hit by cyber attack", "model"),           # comparison word: maybe a new victim
    ("Coles and Woolworths both hit", "model"),                         # two tracked orgs (Coles outside window)
    # real headlines from the first filter-log review:
    ("Major Australian energy giant Origin hit by cyberhack", "model"),             # was wrongly skipped
    ("Bunnings discovers further data breach affecting customer information", "model"),
    ("Monash IVF says stolen patient data published online", "model"),
    ("Woolworths cyberattack leaves supermarket shelves bare", "attach"),            # impact story, no new facts
    ("Surfing icon hit by phishing scam", "model"),                                   # lowercase 'icon' is not Icon Oncology
    ("ICON cyber attack: patients told to watch for scams", "attach"),               # capitals = the company
    ("Russian crypto operators fight extradition over North Korean-sponsored cybercrime", "model"),
]


def test_cases():
    for title, want in CASES:
        got = d(title)
        assert got == want, f"{title!r}: got {got}, want {want}"


def test_window_and_primary():
    assert d("Woolworths hack fallout continues", day="2027-02-01") == "model"   # outside 21 days
    assert d("How to read an ASX notice", primary=True) == "model"              # primary sources bypass


if __name__ == "__main__":
    test_cases(); test_window_and_primary()
    for t, w in CASES:
        print(f"  {d(t):6}  {t}")
    print("pass")
