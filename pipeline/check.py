"""Data sanity check, printed at the end of every run. It changes nothing: it only
flags patterns that have meant bugs before, so they show up in the Action log."""
from datetime import date

from .util import norm_text, parse_day, today


def _short(name):
    words = [w for w in norm_text(name).split() if w not in {"the", "group", "limited", "ltd", "pty", "holdings", "inc"}]
    return " ".join(words[:2])


def check_data(incidents, start_date, log):
    issues = []
    by_name = {}
    for i in incidents:
        by_name.setdefault(_short(i["organisation"]), []).append(i)
    for name, group in by_name.items():
        group.sort(key=lambda i: i.get("disclosed_date") or "")
        for a, b in zip(group, group[1:]):
            da, db = parse_day(a.get("disclosed_date")), parse_day(b.get("disclosed_date"))
            if da and db and (db - da).days <= 90:
                issues.append(f"same name within 90 days: {a['organisation']} {a['disclosed_date']} / {b['organisation']} {b['disclosed_date']}")
    t = today().isoformat()
    for i in incidents:
        d = i.get("disclosed_date") or ""
        if not d:
            issues.append(f"no date: {i['organisation']}")
        elif d > t:
            issues.append(f"future date: {i['organisation']} {d}")
        elif d < start_date:
            issues.append(f"before start date: {i['organisation']} {d}")
        if not i["sources"]:
            issues.append(f"no sources: {i['organisation']}")
        elif all(not s.get("date") for s in i["sources"]):
            issues.append(f"all sources undated: {i['organisation']} {d}")
        if i.get("detected_date") and d and i["detected_date"] > d:
            issues.append(f"detected after disclosed: {i['organisation']}")
    if issues:
        log(f"Data check: {len(issues)} thing(s) to look at")
        for line in issues[:25]:
            log(f"  - {line}")
    else:
        log("Data check: clean")
    return issues
