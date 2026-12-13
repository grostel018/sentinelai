"""Every paper cited in the repo docs is on the checked source list (self-review I17, I18; Block 9).

`docs/literature-sources.md` is machine-readable: each `### <ID>. ...` entry has a `- key:` line (one or more
citation keys), a `- verified: yes|partial|no` line, and review papers a `- theme:` line. This test counts the
list and scans every doc for citation keys (arXiv ids, DOIs, Zenodo records, academic URLs).
"""
import glob
import os
import re
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCS = os.path.join(REPO, "docs")
LIT = os.path.join(DOCS, "literature-sources.md")
SCAN_GLOBS = ("docs/**/*.md", "ml_study/*.md", "victim/logs/external/*/SOURCE.md")
REPORT_DOCS = ("docs/story.md", "docs/report.md", "docs/presentation.md", "docs/defense-prep.md",
               "docs/course-requirements.md", "docs/operator-results.md", "docs/dataset.md")
NEW_THEMES = {"llm-agent-detection", "ai-honeypots", "bot-vs-human", "reverse-turing", "defensive-injection"}
REVIEW_THEMES = NEW_THEMES | {"baseline"}
REVIEW_SECTION = "Review papers"


ACADEMIC_HOSTS = ("repository.rit.edu", "projekter.aau.dk", "hal.science", "pmc.ncbi.nlm.nih.gov",
                  "cseweb.ucsd.edu", "air.unimi.it", "iacis.org", "ceur-ws.org", "www.eecis.udel.edu",
                  "peerj.com", "www.nature.com/articles", "link.springer.com",
                  "reproducible.cs.princeton.edu", "github.com/kotivahdit", "www.usenix.org",
                  "ieeexplore.ieee.org", "dl.acm.org", "openreview.net")
_ARXIV = re.compile(r"(?:arxiv[^0-9\n]{0,40}?|alphaxiv\.org/abs/)(\d{4}\.\d{4,5})(?:v\d+)?", re.I)
_DOI = re.compile(r"\b(10\.\d{4,9}/[^\s,;)\]>\"'`|]+)")
_URL = re.compile(r"(?:https?://|(?<![\w.-]))(" + "|".join(re.escape(h) for h in ACADEMIC_HOSTS)
                  + r")([^\s,;)\]>\"'`|?#\\…]*)", re.I)
_ZENODO = re.compile(r"zenodo\.org/records?/(\d+)|Zenodo (\d{6,})")
_TRAIL = ".,:;/"


def citation_keys(text):
    """Normalised citation keys (arxiv:, doi:, zenodo:, url:) found in `text`."""
    keys = {"arxiv:" + m.group(1) for m in _ARXIV.finditer(text)}
    keys |= {"doi:" + m.group(1).rstrip(_TRAIL).lower() for m in _DOI.finditer(text)}
    keys |= {"zenodo:" + (m.group(1) or m.group(2)) for m in _ZENODO.finditer(text)}
    keys |= {"url:" + (m.group(1).lower() + m.group(2)).rstrip(_TRAIL) for m in _URL.finditer(text)
             if m.group(2).rstrip(_TRAIL)}  # a bare host with no path names no source
    return keys


def parse_sources(text):
    """One dict per `### ID. ...` entry of the source list."""
    entries, section, cur = [], None, None
    for line in text.splitlines():
        if line.startswith("## "):
            section, cur = line[3:].strip(), None
        elif line.startswith("### "):
            cur = {"id": line[4:].split(".", 1)[0].strip(), "section": section, "keys": set(),
                   "theme": None, "verified": None, "aliases": []}
            entries.append(cur)
        elif cur is not None:
            m = re.match(r"\s*- (key|alias|theme|verified):\s*(.*)", line)
            if not m:
                continue
            field, value = m.groups()
            if field == "key":
                cur["keys"] |= {k.strip().strip("`") for k in value.split(",") if k.strip()}
            elif field == "alias":
                cur["aliases"] += [a.strip() for a in value.split(",") if a.strip()]
            elif field == "theme":
                cur["theme"] = value.strip()
            else:
                cur["verified"] = (value.split() or [None])[0]
    return entries


def unverifiable_leaks(entries, text):
    """{key or alias: entry id} for every `verified: no` entry that `text` cites by key or (any case) alias."""
    keys, low = citation_keys(text), text.lower()
    out = {}
    for e in entries:
        if e["verified"] == "no":
            out.update({k: e["id"] for k in e["keys"] if k in keys})
            out.update({a: e["id"] for a in e["aliases"] if a.lower() in low})
    return out


def missing_keys(docs, listed):
    """{key: [doc paths]} for every citation key in `docs` (path -> text) that is not in `listed`."""
    out = {}
    for path, text in docs.items():
        for k in citation_keys(text) - set(listed):
            out.setdefault(k, []).append(path)
    return {k: sorted(v) for k, v in out.items()}


def _read(rel):
    with open(os.path.join(REPO, rel), encoding="utf-8", errors="replace") as f:
        return f.read()


def scanned_docs():
    out = {}
    for pattern in SCAN_GLOBS:
        for path in glob.glob(os.path.join(REPO, pattern), recursive=True):
            rel = os.path.relpath(path, REPO).replace(os.sep, "/")
            if os.path.abspath(path) != os.path.abspath(LIT):
                out[rel] = _read(rel)
    return out


class CitationParsing(unittest.TestCase):
    def test_key_normalisation(self):
        t = ("arXiv 2410.13919, https://arxiv.org/pdf/2410.13919v2 and https://www.alphaxiv.org/abs/2605.01962; "
             "doi:10.1038/S41597-026-08668-0: and https://zenodo.org/records/21260400 and Zenodo 6670113; "
             "https://repository.rit.edu/theses/12605, https://link.springer.com/article/10.1007/s10207-026-01221-5")
        self.assertEqual(citation_keys(t), {
            "arxiv:2410.13919", "arxiv:2605.01962", "doi:10.1038/s41597-026-08668-0",
            "zenodo:21260400", "zenodo:6670113", "url:repository.rit.edu/theses/12605",
            "url:link.springer.com/article/10.1007/s10207-026-01221-5", "doi:10.1007/s10207-026-01221-5"})

    def test_parse_sources(self):
        s = parse_sources("## Review papers\n### N1. A (2024). T.\n- key: arxiv:2410.13919, doi:10.1/x\n"
                          "- theme: ai-honeypots\n- verified: partial — body numbers\n## Checked, not cited\n"
                          "### X1. B.\n- key: url:github.com/kotivahdit/sessionkind\n- verified: no — not found\n")
        self.assertEqual([e["id"] for e in s], ["N1", "X1"])
        self.assertEqual(s[0]["keys"], {"arxiv:2410.13919", "doi:10.1/x"})
        self.assertEqual((s[0]["section"], s[0]["theme"], s[0]["verified"]),
                         ("Review papers", "ai-honeypots", "partial"))
        self.assertEqual((s[1]["section"], s[1]["verified"]), ("Checked, not cited", "no"))

    def test_bare_and_upper_case_hosts(self):
        t = ("HTTPS://HAL.science/hal-05559426, www.usenix.org/conference/usenixsecurity22/presentation/arp and "
             "https://ieeexplore.ieee.org/document/5504793 dl.acm.org/doi/x openreview.net/forum?id=1")
        self.assertTrue({"url:hal.science/hal-05559426",
                         "url:www.usenix.org/conference/usenixsecurity22/presentation/arp",
                         "url:ieeexplore.ieee.org/document/5504793", "url:dl.acm.org/doi/x",
                         "url:openreview.net/forum"} <= citation_keys(t), citation_keys(t))

    def test_alias_of_unverifiable_source_is_caught(self):
        s = parse_sources("## Checked, not cited\n### X21. K.\n- key: url:github.com/kotivahdit/sessionkind\n"
                          "- alias: sessionkind, Deception Detected\n- verified: no — not found\n"
                          "### X1. B.\n- key: arxiv:2410.13919\n- alias: Palisade\n- verified: yes — ok\n")
        self.assertEqual(s[0]["aliases"], ["sessionkind", "Deception Detected"])
        self.assertEqual(unverifiable_leaks(s, "As the SessionKind tool shows; Palisade too."),
                         {"sessionkind": "X21"})
        self.assertEqual(unverifiable_leaks(s, "github.com/kotivahdit/sessionkind"),
                         {"url:github.com/kotivahdit/sessionkind": "X21", "sessionkind": "X21"})

    def test_unlisted_key_is_reported(self):
        self.assertEqual(missing_keys({"docs/x.md": "see arXiv 2410.13919 and arXiv 2611.12386"},
                                      {"arxiv:2410.13919"}),
                         {"arxiv:2611.12386": ["docs/x.md"]})


@unittest.skipUnless(os.path.isfile(os.path.join(DOCS, "README.md")), "docs/ not shipped to the victim")
class CitationRepo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = parse_sources(_read("docs/literature-sources.md")) if os.path.exists(LIT) else []
        cls.review = [e for e in cls.entries if e["section"] == REVIEW_SECTION]

    def test_every_entry_has_key_and_flag(self):
        bad = [e["id"] for e in self.entries if not e["keys"] or e["verified"] not in ("yes", "partial", "no")]
        self.assertTrue(self.entries, "no entries parsed")
        self.assertEqual(bad, [])

    def test_review_count_between_20_and_30(self):
        self.assertTrue(20 <= len(self.review) <= 30, f"{len(self.review)} review papers")

    def test_new_theme_at_least_8(self):
        n = sum(1 for e in self.review if e["theme"] in NEW_THEMES)
        self.assertGreaterEqual(n, 8)

    def test_review_papers_are_verified(self):
        bad = [e["id"] for e in self.review if e["verified"] not in ("yes", "partial") or e["theme"] not in REVIEW_THEMES]
        self.assertTrue(self.review, "no review papers")
        self.assertEqual(bad, [])

    def test_every_doc_citation_is_listed(self):
        listed = set().union(*(e["keys"] for e in self.entries)) if self.entries else set()
        self.assertEqual(missing_keys(scanned_docs(), listed), {})

    def test_unverifiable_not_in_report_docs(self):
        self.assertTrue(self.entries, "no entries parsed")
        report = "\n".join(_read(rel) for rel in REPORT_DOCS if os.path.exists(os.path.join(REPO, rel)))
        self.assertEqual(unverifiable_leaks(self.entries, report), {})


if __name__ == "__main__":
    unittest.main()
