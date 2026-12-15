"""Deduplication: many articles about one event collapse into ONE incident.

Layer 1 (run.py): an article URL or headline already processed is skipped.
Layer 2 (here):   each extracted incident is matched to an existing incident
                  for the same organisation within merge_window_days. A match
                  adds the article as another source instead of a new card.
                  Unclear name matches go to the model as a tie-breaker.
"""
from difflib import SequenceMatcher

from .util import org_key, parse_day, slugify

GENERIC = {"bank", "council", "health", "government", "university", "group", "services", "department"}


def _names_match(a, b):
    """1.0 = certain match, 0.0 = no match, in between = unclear."""
    if a == b:
        return 1.0
    ta, tb = set(a.split()), set(b.split())
    short, long_ = (ta, tb) if len(ta) <= len(tb) else (tb, ta)
    if short and short <= long_ and not short <= GENERIC and len(" ".join(short)) >= 5:
        return 1.0  # 'woolworths' inside 'woolworths supermarkets'
    return SequenceMatcher(None, a, b).ratio()


def _event_day(rec):
    return parse_day(rec.get("disclosed_date")) or parse_day(rec.get("first_seen"))


def find_match(new, incidents, window_days, aliases, tie_breaker=None):
    key = org_key(new["organisation"], aliases)
    day = parse_day(new.get("disclosed_date")) or parse_day(new.get("_published"))
    # No incident date in the text: the publish date may be a late follow-up story,
    # so look further back for the same organisation before starting a new card.
    if not new.get("disclosed_date"):
        window_days = max(window_days, 90)
    unclear = []
    for inc in incidents:
        inc_day = _event_day(inc)
        if day and inc_day and abs((day - inc_day).days) > window_days:
            continue
        best = max(_names_match(key, k) for k in inc["keys"])
        if best >= 0.88:
            return inc
        if best >= 0.6:
            unclear.append(inc)
    if unclear and tie_breaker:
        chosen = tie_breaker(new, [(i["id"], f"{i['organisation']}: {i['summary']}") for i in unclear[:5]])
        return next((i for i in unclear if i["id"] == chosen), None)
    return None


def _drop_other(rec):
    """'Other' is only kept when nothing more specific is known."""
    for field, other in (("attack_types", "Other"), ("data_types", "other")):
        if len(rec[field]) > 1 and other in rec[field]:
            rec[field].remove(other)


def find_by_name(name, incidents, aliases):
    """Most recent incident with the same organisation key, any date. Used for
    undated tracker entries, which describe incidents we may have seen weeks ago."""
    key = org_key(name, aliases)
    same = [i for i in incidents if any(_names_match(key, k) >= 0.88 for k in i["keys"])]
    return max(same, key=lambda i: i.get("disclosed_date") or "", default=None)


def repair_undated(incidents, aliases):
    """Merge away cards created from undated tracker entries (once stamped with the
    run date). A card is repaired when it has ANY undated source and an OLDER card
    with the same name exists: its sources move to that card (undated ones take its
    date, dated ones keep theirs) and it is removed. Returns the organisations repaired."""
    fixed = []
    for rec in sorted(incidents, key=lambda i: i.get("disclosed_date") or "", reverse=True):
        if rec not in incidents or not any(not s.get("date") for s in rec["sources"]):
            continue
        rec_day = rec.get("disclosed_date") or ""
        twins = [i for i in incidents if i is not rec and (i.get("disclosed_date") or "") < rec_day
                 and any(_names_match(a, b) >= 0.88 for a in rec["keys"] for b in i["keys"])]
        if not twins:
            continue
        target = max(twins, key=lambda i: i.get("disclosed_date") or "")
        for s in rec["sources"]:
            add_source(target, dict(s, date=s.get("date") or target.get("disclosed_date")))
        for field in ("data_types", "third_parties", "threat_actors", "related_organisations"):
            for v in rec.get(field, []):
                if v not in target[field]:
                    target[field].append(v)
        incidents.remove(rec)
        fixed.append(rec["organisation"])
    return fixed


def _absorb_card(target, rec):
    """Fold one whole card into another: sources (keeping their own dates; undated
    ones take the target's), lists unioned, largest record count, earliest dates."""
    for s in rec["sources"]:
        add_source(target, dict(s, date=s.get("date") or target.get("disclosed_date")))
    for field in ("keys", "data_types", "third_parties", "threat_actors", "related_organisations",
                  "attack_types", "ransom_demands"):
        for v in rec.get(field, []):
            if v not in target.setdefault(field, []):
                target[field].append(v)
    if (rec.get("records_affected") or 0) > (target.get("records_affected") or 0):
        target["records_affected"] = rec["records_affected"]
    target["detected_date"] = _min_date(target.get("detected_date"), rec.get("detected_date"))
    target["disclosed_date"] = _min_date(target.get("disclosed_date"), rec.get("disclosed_date"))
    target["data_for_sale"] = target.get("data_for_sale") or rec.get("data_for_sale")
    _add_milestones(target, rec)


def merge_aliased(incidents, aliases, window_days=90):
    """Cards whose names map to the same alias in config (e.g. 'afg crm' and
    'australian finance group' -> 'australian finance') within window_days are one
    incident: the newer folds into the older. This is the manual lever for duplicates
    that differ by name. Returns the organisations merged."""
    canon = lambda rec: {aliases.get(k, k) for k in rec["keys"]} | {org_key(rec["organisation"], aliases)}
    merged = []
    for rec in sorted(incidents, key=lambda i: i.get("disclosed_date") or "", reverse=True):
        if rec not in incidents:
            continue
        mine, day = canon(rec), parse_day(rec.get("disclosed_date"))
        for other in incidents:
            od = parse_day(other.get("disclosed_date"))
            if other is rec or not (mine & canon(other)) or (other.get("disclosed_date") or "") > (rec.get("disclosed_date") or ""):
                continue
            if day and od and (day - od).days > window_days:
                continue
            _absorb_card(other, rec)
            incidents.remove(rec)
            merged.append(f"{rec['organisation']} -> {other['organisation']}")
            break
    return merged


def fix_dates(rec):
    """Invariant: an incident can't be disclosed before it was detected. When reports
    disagree by a day or so, the detection date wins as the disclosure date."""
    if rec.get("detected_date") and rec.get("disclosed_date") and rec["detected_date"] > rec["disclosed_date"]:
        rec["disclosed_date"] = rec["detected_date"]
    # Any source still undated takes the incident's date, so timelines stay in order.
    for s in rec.get("sources", []):
        if not s.get("date"):
            s["date"] = rec.get("disclosed_date")


def _min_date(a, b):
    vals = [v for v in (a, b) if v]
    return min(vals) if vals else None


def new_incident(new, source, aliases):
    day = new.get("disclosed_date") or new.get("_published")
    rec = {
        "id": f"{slugify(new['organisation'])}-{day}",
        "organisation": new["organisation"],
        "keys": [org_key(new["organisation"], aliases)],
        "parent_organisation": new["parent_organisation"],
        "related_organisations": list(new["related_organisations"]),
        "third_parties": [new["third_party"]] if new["third_party"] else [],
        "sector": new["sector"], "government_level": new["government_level"], "state": new["state"],
        "attack_types": [new["attack_type"]],
        "data_types": list(new["data_types"]),
        "records_affected": new["records_affected"],
        "detected_date": new["detected_date"],
        "disclosed_date": new["disclosed_date"] or new.get("_published"),
        "data_confirmed_taken": new["data_confirmed_taken"],
        "threat_actors": [new["threat_actor"]] if new["threat_actor"] else [],
        "ransom_demands": [new["ransom_demand"]] if new["ransom_demand"] else [],
        "data_for_sale": new["data_for_sale"],
        "asx_listed": new["asx_listed"],
        "summary": new["summary"],
        "summary_from_primary": bool(source and source["primary"]),
        "milestones": [],
        "first_seen": new.get("_published"),
        "sources": [],
    }
    _add_milestones(rec, new)
    if source:
        add_source(rec, source)
    return rec


def _add_milestones(rec, new):
    """Union of dated milestones; the same label on the same day is kept once."""
    have = {(m["date"], m["label"].lower()) for m in rec.setdefault("milestones", [])}
    for m in new.get("milestones") or []:
        if (m["date"], m["label"].lower()) not in have:
            rec["milestones"].append(m)
            have.add((m["date"], m["label"].lower()))
    rec["milestones"].sort(key=lambda m: m["date"])


def add_source(rec, source):
    if all(s["url"] != source["url"] for s in rec["sources"]):
        rec["sources"].append(source)
        rec["sources"].sort(key=lambda s: (not s["primary"], s.get("date") or ""))


def merge_into(rec, new, source, aliases):
    key = org_key(new["organisation"], aliases)
    if key not in rec["keys"]:
        rec["keys"].append(key)
    for field, many in (("related_organisations", new["related_organisations"]),
                        ("third_parties", [new["third_party"]] if new["third_party"] else []),
                        ("attack_types", [new["attack_type"]]),
                        ("data_types", new["data_types"]),
                        ("threat_actors", [new["threat_actor"]] if new["threat_actor"] else []),
                        ("ransom_demands", [new["ransom_demand"]] if new["ransom_demand"] else [])):
        for v in many:
            if v and v.lower() not in (x.lower() for x in rec[field]):
                rec[field].append(v)
    # A named supplier makes 'Unnamed supplier' redundant.
    if len(rec["third_parties"]) > 1 and "Unnamed supplier" in rec["third_parties"]:
        rec["third_parties"].remove("Unnamed supplier")
    _drop_other(rec)
    _add_milestones(rec, new)
    # The largest reported figure wins: early reports often understate.
    if new["records_affected"] and (rec["records_affected"] or 0) < new["records_affected"]:
        rec["records_affected"] = new["records_affected"]
    rec["detected_date"] = _min_date(rec["detected_date"], new["detected_date"])
    rec["disclosed_date"] = _min_date(rec["disclosed_date"], new["disclosed_date"])
    if new["data_confirmed_taken"] is True or rec["data_confirmed_taken"] is None:
        rec["data_confirmed_taken"] = new["data_confirmed_taken"] if new["data_confirmed_taken"] is not None else rec["data_confirmed_taken"]
    rec["data_for_sale"] = rec["data_for_sale"] or new["data_for_sale"]
    if rec["asx_listed"] is None:
        rec["asx_listed"] = new["asx_listed"]
    for field in ("parent_organisation", "government_level"):
        rec[field] = rec[field] or new[field]
    if rec["state"] == "Unknown":
        rec["state"] = new["state"]
    if rec["sector"] == "Other":
        rec["sector"] = new["sector"]
    # Prefer a summary written from a primary source over news coverage.
    if source and source["primary"] and not rec["summary_from_primary"] and new["summary"]:
        rec["summary"], rec["summary_from_primary"] = new["summary"], True
    if source:
        add_source(rec, source)
