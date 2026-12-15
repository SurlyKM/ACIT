"""Turns article text into structured incident facts with a small, cheap model.

Only facts and a short summary written in the model's own words are kept.
Article text is sent to the model and then thrown away, never stored.
The API key and model come from generic env vars (LLM_API_KEY, LLM_MODEL).
"""
import json
import os
import re

import anthropic

# `or` (not a get() default) because GitHub passes an unset variable as an empty string.
MODEL = os.environ.get("LLM_MODEL") or "claude-haiku-5-5"

SECTORS = ["Retail", "Health", "Government", "Finance", "Education", "Technology",
           "Telecommunications", "Logistics", "Travel and hospitality", "Energy and utilities",
           "Legal and professional", "Not-for-profit", "Media", "Other"]
ATTACK_TYPES = ["Data breach", "Ransomware", "DDoS", "Unauthorised access", "Third party",
                "Social engineering", "Card skimming", "Insider", "Other"]
DATA_TYPES = ["name", "contact", "dob", "address", "financial", "health", "id_documents",
              "credentials", "employment", "other"]
STATES = ["NSW", "VIC", "QLD", "WA", "SA", "TAS", "ACT", "NT", "National", "Unknown"]

EVENT_TYPES = ["new incident", "update", "knock-on", "old incident follow-up", "denied claim", "not an incident"]

FIELDS = f"""THE VICTIM is the organisation whose OWN systems or data were hacked, breached, attacked or
accessed without authorisation (directly, or through a supplier holding its data). Being hurt by SOMEONE
ELSE's incident (lost sales, supply disruption, an app that relies on a breached partner) does NOT make an
organisation a victim: that is a knock-on, recorded on the victim's incident.

Each incident is a JSON object with exactly these keys:
- organisation: THE VICTIM's usual name (e.g. "Woolworths Group"). It MUST be named in the text.
  If the victim is not named (e.g. "a big four bank", "a Queensland department"), leave that incident out.
- event_type: one of {EVENT_TYPES}:
    "new incident"  = the victim's incident is being reported for the first time;
    "update"        = new facts about the victim's incident (still the victim's card);
    "knock-on"      = ONLY use if the attacked organisation is not named at all;
    "old incident follow-up" = a fine, penalty, lawsuit, class action, court case, inquiry, anniversary or
                      cost report about an incident that HAPPENED before {{start}};
    "denied claim"  = the organisation denies being breached;
    "not an incident" = scams aimed at the public, insider misuse that isn't hacking, policy, opinion, advice.
  For a story about a supplier or customer hurt by another organisation's attack (e.g. "Ingham's says the
  Woolworths cyber attack will cost it $20m"), return the ATTACKED organisation (Woolworths) as an "update"
  and list the hurt organisation under knock_on.
- status: "confirmed" if the organisation, a regulator or police confirmed it; "claimed" if only an
  attacker, a leak site or unnamed sources claim it so far.
- knock_on: list of {{"organisation": "...", "impact": "<=12 words"}} for organisations hurt by this
  incident WITHOUT being breached themselves (may be empty).
- parent_organisation: owner if it is a subsidiary or brand, else null
- related_organisations: other organisations whose data was exposed in the SAME event (list, may be empty)
- third_party: the NAMED company whose systems were breached and exposed this victim's data (e.g. "Salesforce",
  "Bazaarvoice"). If a supplier was involved but not named, use exactly "Unnamed supplier". If no supplier was
  involved, null. Never the victim itself and never its parent company (owners go in parent_organisation).
- sector: one of {SECTORS}
- government_level: "Federal", "State" or "Local" for a government body, else null
- state: one of {STATES} (where the organisation is based; National for nationwide brands)
- attack_type: one of {ATTACK_TYPES} (Third party when it came via a supplier). Use Other only if nothing else fits.
- data_types: list from {DATA_TYPES}, only types the text says were exposed
- records_affected: integer number of people or records exposed if stated, else null
- detected_date: YYYY-MM-DD when the organisation detected it, if stated, else null
- disclosed_date: YYYY-MM-DD when it was made public, if known, else null
- data_confirmed_taken: true if data was confirmed accessed or stolen, false if the text says no data was taken, else null
- threat_actor: group or seller named in the text, else null
- ransom_demand: short description of any ransom demand stated (e.g. "US$100k-200k for the data"), else null
- data_for_sale: true if stolen data is reported as listed for sale or leaked, else false
- asx_listed: true if the victim is an ASX-listed company, false if clearly not, else null
- official_statement: true if THIS text is the organisation's, a regulator's or the ASX's own statement
- report_note: at most 18 words, your own words: what THIS report adds about the incident (e.g. "Second
  incident found; online shopping and rewards shut down"). Plain facts, never mention the article itself.
- milestones: dated events this text states for the incident, as a list of {{"date": "YYYY-MM-DD", "label": "..."}}
  with short labels such as "Detected", "Disclosed", "Data listed for sale", "Ransom demanded",
  "Second incident", "Services restored", "Customers notified", "Regulator notified". Only dates the text gives.
- summary: at most 30 words in your OWN words (never copied sentences): what happened, to whom, what was
  affected. State facts directly. NEVER mention the headline, article, snippet, reporting or missing text
  (no "a headline says", "the article text was unavailable", "details are unknown")."""

ARTICLE_PROMPT = f"""You extract cyber security incident facts for an Australian incident tracker.
Read the article and return ONLY JSON: {{"incidents": [ ... ]}}. Incidents dated before {{start}} are out of scope.
Include an incident only if an organisation in Australia (or its Australian customers or staff)
was affected by a cyber attack, breach or cyber-caused outage. Scam warnings, opinion pieces,
general statistics and incidents with no Australian victim return {{"incidents": []}}.
A roundup article that lists several incidents returns one object per incident.
Use only facts in the text. Do not guess numbers or dates. If only a headline is available, extract what
the headline itself states and leave the rest null.
{FIELDS}"""

TRACKER_PROMPT = f"""You extract cyber security incidents from a page that lists many Australian incidents.
Return ONLY JSON: {{"incidents": [ ... ]}} with one object per incident on the page,
dated on or after {{start}}. Links appear inline as "text [url]".
Add one more key to each object:
- source_urls: the original source links the page cites for THAT incident, copied exactly
  from the [url] markers (company, ASX, government or news links). Never invent a URL.
{FIELDS}"""

SAME_PROMPT = """Two descriptions of Australian cyber incidents. Is the NEW one the same incident
(same victim and same event, or a follow-up update of it) as any of the CANDIDATES?
Return ONLY JSON: {"match": <candidate id or null>}"""

_client = None


def client():
    global _client
    if _client is None:
        key = os.environ.get("LLM_API_KEY")
        if not key:
            raise SystemExit("LLM_API_KEY is not set: add it under Settings > Secrets and variables > Actions")
        _client = anthropic.Anthropic(api_key=key, max_retries=4)
    return _client


def _ask(system, user, max_tokens=4000):
    msg = client().messages.create(
        model=MODEL, max_tokens=max_tokens, system=system,
        messages=[{"role": "user", "content": user}],
    )
    text = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
    if msg.stop_reason == "max_tokens":
        print(f"  model output cut off at max_tokens={max_tokens}; that answer may be incomplete", flush=True)
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        return {}
    try:
        return json.loads(match.group(0))
    except json.JSONDecodeError:
        print("  could not parse model output as JSON", flush=True)
        return {}


UNNAMED = re.compile(r"\b(unknown|unnamed|unidentified|not named|undisclosed|anonymous)\b|^(an?|the|one of)\b", re.I)
META_TALK = re.compile(r"\b(headline|article( text| body)?|snippet|the report(ing)?)\b[^.]*\.?\s*", re.I)


SUPPLIER_GENERIC = set("""unnamed unknown undisclosed third party third-party provider providers platform platforms
supplier suppliers system systems service services vendor software web website portal hosting host booking
accommodation reservation reservations fundraising employee inquiry enquiry loyalty program programme app
application cloud it technology tech shared marketing email crm payment payments review reviews data a an the
of its for and external outsourced partner""".split())


def clean_supplier(name, victim="", parent=""):
    """Canonical supplier name, 'Unnamed supplier' for generic descriptions,
    or None if it is really the victim itself or its parent company."""
    if not name:
        return None
    name = re.sub(r"\s*\([^)]*\)", "", str(name)).strip(" .,-")  # drop '(shared technology)' etc.
    words = re.findall(r"[a-z0-9]+", name.lower().replace("-", " "))
    if not words or all(w in SUPPLIER_GENERIC for w in words):
        return "Unnamed supplier"
    low = name.lower()
    if low in (str(victim or "").lower(), str(parent or "").lower()):
        return None
    return name[:80]


def _clean(inc):
    """Clamp every field to the allowed shape so bad model output can't break the page."""
    if not isinstance(inc, dict) or not str(inc.get("organisation") or "").strip():
        return None
    if UNNAMED.search(str(inc["organisation"]).strip()):
        return None  # unnamed victims are almost always a named incident seen elsewhere
    pick = lambda v, allowed, default: v if v in allowed else default
    try:
        records = int(inc.get("records_affected")) if inc.get("records_affected") not in (None, "") else None
    except (TypeError, ValueError):
        records = None
    return {
        "organisation": str(inc["organisation"]).strip()[:120],
        "parent_organisation": (lambda p: p if p and p.lower() != str(inc["organisation"]).strip().lower() else None)(
            str(inc.get("parent_organisation") or "").strip() or None),
        "related_organisations": [str(x)[:120] for x in (inc.get("related_organisations") or []) if x][:10],
        "third_party": clean_supplier(inc.get("third_party"), inc.get("organisation"), inc.get("parent_organisation")),
        "sector": pick(inc.get("sector"), SECTORS, "Other"),
        "government_level": pick(inc.get("government_level"), ["Federal", "State", "Local"], None),
        "state": pick(inc.get("state"), STATES, "Unknown"),
        "attack_type": pick(inc.get("attack_type"), ATTACK_TYPES, "Other"),
        "data_types": [d for d in (inc.get("data_types") or []) if d in DATA_TYPES],
        "records_affected": records if records and records > 0 else None,
        "detected_date": inc.get("detected_date") if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(inc.get("detected_date"))) else None,
        "disclosed_date": inc.get("disclosed_date") if re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(inc.get("disclosed_date"))) else None,
        "data_confirmed_taken": inc.get("data_confirmed_taken") if isinstance(inc.get("data_confirmed_taken"), bool) else None,
        "threat_actor": (str(inc.get("threat_actor") or "").strip()[:80] or None),
        "ransom_demand": (str(inc.get("ransom_demand") or "").strip()[:120] or None),
        "data_for_sale": inc.get("data_for_sale") is True,
        "asx_listed": inc.get("asx_listed") if isinstance(inc.get("asx_listed"), bool) else None,
        "official_statement": inc.get("official_statement") is True,
        "summary": _tidy_summary(inc.get("summary")),
        "event_type": inc.get("event_type") if inc.get("event_type") in EVENT_TYPES else "new incident",
        "status": "claimed" if inc.get("status") == "claimed" else "confirmed",
        "knock_on": [{"organisation": str(k.get("organisation", "")).strip()[:80], "impact": str(k.get("impact", "")).strip()[:100]}
                     for k in (inc.get("knock_on") or []) if isinstance(k, dict) and k.get("organisation")][:10],
        "report_note": _tidy_summary(inc.get("report_note"))[:160],
        "milestones": [{"date": m["date"], "label": re.sub(r"\s+", " ", str(m.get("label", ""))).strip()[:40]}
                       for m in (inc.get("milestones") or [])
                       if isinstance(m, dict) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(m.get("date"))) and m.get("label")][:8],
        "source_urls": [u for u in (inc.get("source_urls") or []) if isinstance(u, str) and u.startswith("http")],
    }


def _tidy_summary(text):
    """Belt and braces: drop any sentence that talks about the source instead of the incident."""
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    kept = [s for s in re.split(r"(?<=[.!?])\s+", text) if s and not META_TALK.search(s)]
    return " ".join(kept)[:260] or text[:260]


def extract_article(item, body_text, start="2026-10-01"):
    user = (f"Headline: {item['title']}\nOutlet: {item['outlet']}\nPublished: {item['published']}\n"
            f"Summary: {item.get('snippet', '')}\n\nArticle text:\n{body_text or '(not available)'}")
    out = _ask(ARTICLE_PROMPT.replace("{start}", start), user, max_tokens=2500)
    return [c for c in (_clean(i) for i in out.get("incidents", [])) if c]


def extract_tracker(item, start, chunk_chars=8000):
    # Small chunks: a tracker lists dozens of incidents and one answer per chunk
    # must fit in max_tokens, or the JSON is cut off and the whole chunk is lost.
    text, results = item["text"], []
    for pos in range(0, len(text), chunk_chars - 800):  # small overlap between chunks
        chunk = text[pos: pos + chunk_chars]
        try:
            out = _ask(TRACKER_PROMPT.replace("{start}", start).replace("{{start}}", start), chunk, max_tokens=12000)
        except anthropic.APIError as exc:  # skip this chunk, keep the rest
            print(f"  tracker chunk failed: {exc}", flush=True)
            continue
        for raw in out.get("incidents", []):
            inc = _clean(raw)
            if inc:  # keep only URLs that really appear on the page
                inc["source_urls"] = [u for u in inc["source_urls"] if u in text]
                results.append(inc)
    return results


def same_incident(new, candidates):
    """Tie-breaker for unclear name matches. candidates: list of (id, summary)."""
    lines = "\n".join(f"- id={cid}: {summ}" for cid, summ in candidates)
    out = _ask(SAME_PROMPT, f"NEW: {new['organisation']} ({new.get('disclosed_date')}): {new['summary']}\n\nCANDIDATES:\n{lines}", 600)
    ids = {cid for cid, _ in candidates}
    return out.get("match") if out.get("match") in ids else None
