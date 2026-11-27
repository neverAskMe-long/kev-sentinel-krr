#!/usr/bin/env python3
"""
build_kg.py - AI-3001 Iteration 1 (KEV-Sentinel)

Converts two source files into RDF/Turtle instance data (the A-Box):
  1. CISA KEV catalog        (JSON)  -> kev_data.ttl
  2. MITRE CWE view 1000     (CSV)   -> cwe_data.ttl

Usage:
  python scripts/build_kg.py --kev Dataset/kev.json --cwe Dataset/cwe_1000.csv --out RDF_Knowledge_Graph

It also writes cleaning_log.txt (everything that was skipped, merged or fixed)
which you can quote in your "data cleaning and transformation" description.
"""
import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

from rdflib import Graph, Literal, Namespace, RDF, RDFS, URIRef, XSD

KEV = Namespace("http://example.org/kevsentinel/ontology#")
DATA = Namespace("http://example.org/kevsentinel/data/")

ABSTRACTION_CLASS = {
    "pillar": KEV.WeaknessPillar,
    "class": KEV.WeaknessClass,
    "base": KEV.WeaknessBase,
    "variant": KEV.WeaknessVariant,
}

RELATION_RE = re.compile(r"NATURE:(\w+):CWE ID:(\d+):VIEW ID:(\d+)")
URL_RE = re.compile(r"https?://[^\s;,]+")
CWE_RE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)


def slug(text: str) -> str:
    """Lower-case, replace every run of non-alphanumerics with '-'."""
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").strip().lower()).strip("-")
    return s or "unknown"


def cwe_uri(n: int) -> URIRef:
    return DATA[f"cwe/CWE-{n}"]


def new_graph() -> Graph:
    g = Graph()
    g.bind("kev", KEV)
    g.bind("kd", DATA)
    g.bind("rdfs", RDFS)
    g.bind("xsd", XSD)
    return g


# ---------------------------------------------------------------------------
# CWE
# ---------------------------------------------------------------------------
def load_cwe(path: Path, log: list):
    g = new_graph()
    csv.field_size_limit(10 ** 7)
    known_ids = set()
    parent_links = []  # (child, parent)
    other_abstractions = Counter()
    relations_other_views = 0

    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        cols = {c.strip().lower(): c for c in (reader.fieldnames or [])}
        need = ["cwe-id", "name", "weakness abstraction", "related weaknesses"]
        missing = [c for c in need if c not in cols]
        if missing:
            sys.exit(
                f"CWE file: could not find column(s) {missing}.\n"
                f"Columns found: {list(cols)}\n"
                "Open the CSV, check the header names, and adjust build_kg.py."
            )
        desc_col = cols.get("description")

        for row in reader:
            m = re.search(r"\d+", row[cols["cwe-id"]] or "")
            if not m:
                log.append(f"CWE row skipped (no numeric ID): {row[cols['cwe-id']]!r}")
                continue
            n = int(m.group())
            known_ids.add(n)
            node = cwe_uri(n)
            abstraction = (row[cols["weakness abstraction"]] or "").strip().lower()
            cls = ABSTRACTION_CLASS.get(abstraction)
            if cls is None:
                other_abstractions[abstraction or "(empty)"] += 1
                cls = KEV.Weakness
            g.add((node, RDF.type, cls))
            g.add((node, RDFS.label, Literal((row[cols["name"]] or "").strip())))
            g.add((node, KEV.cweId, Literal(f"CWE-{n}")))
            if desc_col and (row[desc_col] or "").strip():
                g.add((node, RDFS.comment, Literal(row[desc_col].strip())))

            for nature, parent, view in RELATION_RE.findall(row[cols["related weaknesses"]] or ""):
                if nature != "ChildOf":
                    continue
                if view == "1000":
                    parent_links.append((n, int(parent)))
                else:
                    relations_other_views += 1

    # add hierarchy links; create bare nodes for parents missing from the file
    for child, parent in parent_links:
        if parent not in known_ids:
            known_ids.add(parent)
            g.add((cwe_uri(parent), RDF.type, KEV.Weakness))
            g.add((cwe_uri(parent), KEV.cweId, Literal(f"CWE-{parent}")))
            g.add((cwe_uri(parent), RDFS.label, Literal(f"CWE-{parent} (parent not found in file)")))
            log.append(f"CWE-{parent} is a parent of CWE-{child} but has no row in the CSV: bare node created")
        g.add((cwe_uri(child), KEV.isChildOf, cwe_uri(parent)))

    for ab, k in other_abstractions.items():
        log.append(f"{k} CWE row(s) with abstraction '{ab}' typed only as kev:Weakness")
    if relations_other_views:
        log.append(f"{relations_other_views} ChildOf relation(s) from other views ignored (only VIEW ID 1000 kept)")
    if not parent_links:
        log.append("WARNING: no ChildOf relations for view 1000 found - check the 'Related Weaknesses' column format")
    return g, known_ids


# ---------------------------------------------------------------------------
# KEV
# ---------------------------------------------------------------------------
def parse_date(value, cve, field, log):
    try:
        return Literal(date.fromisoformat((value or "").strip()).isoformat(), datatype=XSD.date)
    except ValueError:
        log.append(f"{cve}: invalid {field} {value!r}, skipped")
        return None


def load_kev(path: Path, cwe_ids: set, cwe_graph: Graph, log: list):
    g = new_graph()
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    vulns = data["vulnerabilities"] if isinstance(data, dict) else data

    vendor_spellings = defaultdict(set)
    product_spellings = defaultdict(set)
    seen_cves = set()
    stats = Counter()

    for v in vulns:
        cve = (v.get("cveID") or "").strip()
        if not cve:
            log.append("KEV entry without cveID skipped")
            stats["skipped_no_cve"] += 1
            continue
        if cve in seen_cves:
            log.append(f"{cve}: duplicate entry, merged")
            stats["duplicates"] += 1
        seen_cves.add(cve)
        vuln = DATA[f"vuln/{cve}"]
        g.add((vuln, RDF.type, KEV.Vulnerability))
        g.add((vuln, KEV.cveId, Literal(cve)))

        for field, prop in (("vulnerabilityName", KEV.vulnerabilityName),
                            ("shortDescription", KEV.shortDescription),
                            ("requiredAction", KEV.requiredAction)):
            val = (v.get(field) or "").strip()
            if val:
                g.add((vuln, prop, Literal(val)))

        for field, prop in (("dateAdded", KEV.addedToKevOn), ("dueDate", KEV.dueDate)):
            lit = parse_date(v.get(field), cve, field, log)
            if lit is not None:
                g.add((vuln, prop, lit))

        flag = (v.get("knownRansomwareCampaignUse") or "").strip().lower()
        g.add((vuln, KEV.knownRansomwareUse, Literal(flag == "known", datatype=XSD.boolean)))

        # vendor and product
        vraw = (v.get("vendorProject") or "").strip()
        praw = (v.get("product") or "").strip()
        vs, ps = slug(vraw), slug(praw)
        vendor = DATA[f"vendor/{vs}"]
        product = DATA[f"product/{vs}/{ps}"]
        vendor_spellings[vs].add(vraw)
        product_spellings[(vs, ps)].add(praw)
        if (vendor, RDF.type, KEV.Vendor) not in g:
            g.add((vendor, RDF.type, KEV.Vendor))
            g.add((vendor, RDFS.label, Literal(vraw or "Unknown")))
        if (product, RDF.type, KEV.Product) not in g:
            g.add((product, RDF.type, KEV.Product))
            g.add((product, RDFS.label, Literal(praw or "Unknown")))
            g.add((product, KEV.hasVendor, vendor))
        g.add((vuln, KEV.affectsProduct, product))

        # weaknesses
        raw_cwes = v.get("cwes")
        if raw_cwes is None:
            raw_cwes = []
        elif isinstance(raw_cwes, str):
            raw_cwes = [c.strip() for c in re.split(r"[;,]", raw_cwes) if c.strip()]
        linked = 0
        for c in raw_cwes:
            m = CWE_RE.match(str(c).strip())
            if not m:
                log.append(f"{cve}: weakness value {c!r} is not a CWE-<n> ID, treated as no weakness")
                stats["non_cwe_values"] += 1
                continue
            n = int(m.group(1))
            if n not in cwe_ids:
                cwe_ids.add(n)
                cwe_graph.add((cwe_uri(n), RDF.type, KEV.Weakness))
                cwe_graph.add((cwe_uri(n), KEV.cweId, Literal(f"CWE-{n}")))
                cwe_graph.add((cwe_uri(n), RDFS.label, Literal(f"CWE-{n} (not in view 1000 file)")))
                log.append(f"{cve}: CWE-{n} is not in the view 1000 file, bare Weakness node created")
                stats["cwe_not_in_view"] += 1
            g.add((vuln, KEV.hasWeakness, cwe_uri(n)))
            linked += 1
        if linked == 0:
            stats["no_weakness"] += 1

        # advisories from the notes field
        for url in URL_RE.findall(v.get("notes") or ""):
            url = url.rstrip(").")
            adv = DATA["advisory/" + hashlib.sha1(url.encode()).hexdigest()[:12]]
            g.add((adv, RDF.type, KEV.Advisory))
            g.add((adv, KEV.advisoryUrl, Literal(url, datatype=XSD.anyURI)))
            g.add((vuln, KEV.hasAdvisory, adv))
            stats["advisory_links"] += 1

    for vs, names in vendor_spellings.items():
        if len(names) > 1:
            log.append(f"Vendor spellings merged into one node '{vs}': {sorted(names)}")
    for key, names in product_spellings.items():
        if len(names) > 1:
            log.append(f"Product spellings merged into one node '{'/'.join(key)}': {sorted(names)}")

    stats["vulnerabilities"] = len(seen_cves)
    stats["vendors"] = len(vendor_spellings)
    stats["products"] = len(product_spellings)
    return g, stats


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--kev", required=True, type=Path, help="CISA KEV JSON file")
    ap.add_argument("--cwe", required=True, type=Path, help="MITRE CWE view 1000 CSV file")
    ap.add_argument("--out", required=True, type=Path, help="output folder for the Turtle files")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    log = []
    cwe_graph, cwe_ids = load_cwe(args.cwe, log)
    kev_graph, stats = load_kev(args.kev, cwe_ids, cwe_graph, log)

    cwe_graph.serialize(destination=str(args.out / "cwe_data.ttl"), format="turtle")
    kev_graph.serialize(destination=str(args.out / "kev_data.ttl"), format="turtle")
    (args.out / "cleaning_log.txt").write_text("\n".join(log) + "\n", encoding="utf-8")

    print("=== Build summary ===")
    print(f"CWE triples : {len(cwe_graph)}")
    print(f"KEV triples : {len(kev_graph)}")
    print(f"TOTAL       : {len(cwe_graph) + len(kev_graph)}  (course minimum: 500)")
    for k in ("vulnerabilities", "vendors", "products", "no_weakness", "non_cwe_values",
              "cwe_not_in_view", "advisory_links", "duplicates", "skipped_no_cve"):
        print(f"{k:<16}: {stats.get(k, 0)}")
    print(f"Log lines   : {len(log)}  -> {args.out / 'cleaning_log.txt'}")
    print(f"Wrote {args.out / 'kev_data.ttl'} and {args.out / 'cwe_data.ttl'}")


if __name__ == "__main__":
    main()
