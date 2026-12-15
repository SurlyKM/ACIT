"""Headline pre-filter: decides, before any model call, what to do with an article.

    decide(item, incidents, ...) -> ("skip" | "attach" | "model", rule, incident_or_None)

  1. skip    headline matches an advice / opinion / scam-alert pattern
  2. skip    headline has no incident word AND names no organisation we track
  3. attach  headline names exactly ONE incident we already track (within the
             merge window), has an incident word and no fresh-fact signal: it's
             added to that incident as another source, with no model call
     model   everything else, including headlines with numbers or words like
             'confirms' / 'update', which may change the facts

Primary sources (ASX) and tracker pages never go through the filter.
Patterns live in config/sources.yaml under `prefilter:`.
"""
import re

from .util import norm_text, org_key, parse_day


def _compile(words, stems=False):
    """Whole-word / phrase regex over normalised text. With stems=True a word also
    matches with any ending: 'cyber' catches 'cyberhack', 'hack' catches 'hacking'."""
    if not words:
        return None
    alts = "|".join(re.escape(norm_text(w).strip()) for w in words if norm_text(w).strip())
    return re.compile(rf"\b(?:{alts})" + (r"\w*" if stems else r"\b"))


class PreFilter:
    def __init__(self, cfg, aliases, window_days):
        self.on = cfg.get("enabled", False)
        self.shadow = cfg.get("shadow", False)
        self.fast_path = cfg.get("fast_path", True)
        self.skip_re = _compile(cfg.get("skip_patterns", []))
        self.incident_re = _compile(cfg.get("incident_words", []), stems=True)
        self.fresh_re = _compile(cfg.get("fresh_fact_words", []))
        self.window = window_days
        self.aliases = aliases
        # alias variants grouped by canonical key, e.g. 'national australia bank' -> {'nab', ...}
        self.variants = {}
        for variant, key in aliases.items():
            self.variants.setdefault(key, set()).add(variant)

    def _names(self, inc):
        names = {norm_text(inc["organisation"]).strip(), org_key(inc["organisation"], self.aliases)} | set(inc["keys"])
        # very short automatic names ('ag', 'abc') match too much by accident...
        names = {n for n in names if len(n.strip()) >= 4}
        # ...but short aliases you listed yourself in config ('nab', 'cba') are trusted
        for k in inc["keys"]:
            names |= self.variants.get(k, set())
        return {re.sub(r"\s+", " ", n).strip() for n in names if len(n.strip()) >= 3}

    @staticmethod
    def _mentions(name, head_norm, title_raw):
        """Long names match anywhere (case-insensitive). Short ones (under 5 letters)
        must appear in CAPITALS, as acronyms do: 'NAB' yes, 'surfing icon' no."""
        if len(name) >= 5:
            return re.search(rf"\b{re.escape(name)}\b", head_norm) is not None
        return re.search(rf"\b{re.escape(name.upper())}\b", title_raw) is not None

    def decide(self, item, incidents):
        if not self.on or item.get("primary") or item.get("kind") != "article":
            return "model", "not filtered", None
        text = norm_text(f"{item['title']} {item.get('snippet', '')[:200]}")
        head = norm_text(item["title"])
        if self.skip_re and self.skip_re.search(head):
            return "skip", f"skip pattern '{self.skip_re.search(head).group(0)}'", None
        day = parse_day(item.get("published"))
        hits, named_anywhere = [], set()
        for inc in incidents:
            if not any(self._mentions(n, head, item["title"]) for n in self._names(inc)):
                continue
            named_anywhere.add(inc["keys"][0])          # tracked org named, any date
            inc_day = parse_day(inc.get("disclosed_date")) or parse_day(inc.get("first_seen"))
            if not (day and inc_day and abs((day - inc_day).days) > self.window):
                hits.append(inc)                        # ...and within the merge window
        # A headline naming a tracked organisation is never skipped for lacking an
        # incident word: "Woolworths confirms 14 million affected" matters.
        has_incident_word = not self.incident_re or bool(self.incident_re.search(text))
        if not hits and not has_incident_word:
            return "skip", "no incident word", None
        if not self.fast_path:
            return "model", "passed", None
        if re.search(r"\d", head) or (self.fresh_re and self.fresh_re.search(head)):
            return "model", "fresh-fact signal", None
        if len(named_anywhere) > 1:
            return "model", "names several tracked organisations", None
        if not has_incident_word:
            return "model", "names a tracked org but no incident word", None  # e.g. a share-price story
        if len(hits) == 1:
            return "attach", f"repeat coverage of {hits[0]['organisation']}", hits[0]
        return "model", ("names several tracked organisations" if hits else "new organisation"), None
