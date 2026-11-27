#!/usr/bin/env python3
"""
run_queries_local.py - run every SPARQL file locally with rdflib (no GraphDB needed).

Use it to check that the queries and data work BEFORE you open GraphDB, and to save
result CSVs in Results/. GraphDB is still what you demonstrate at the review.

Usage:
  python scripts/run_queries_local.py --data RDF_Knowledge_Graph/cwe_data.ttl RDF_Knowledge_Graph/kev_data.ttl \
         --ontology Ontology/kev_ontology.ttl --queries SPARQL_Queries --out Results --inference

  --inference   runs the OWL 2 RL reasoner (package owlrl) first. Needed for q10-q14.
                On the full real data this can take several minutes - that is normal.
Files named graphdb_*.rq are skipped (they only work inside GraphDB).
"""
import argparse
import csv
import sys
import time
from pathlib import Path

from rdflib import Graph


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", nargs="+", required=True, type=Path)
    ap.add_argument("--ontology", required=True, type=Path)
    ap.add_argument("--queries", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--inference", action="store_true")
    ap.add_argument("--show", type=int, default=5, help="rows to print per query")
    args = ap.parse_args()

    g = Graph()
    g.parse(args.ontology)
    for p in args.data:
        g.parse(p)
    explicit = len(g)
    print(f"Loaded {explicit} explicit triples")

    if args.inference:
        try:
            import owlrl
        except ImportError:
            sys.exit("pip install owlrl   (needed for --inference)")
        t = time.time()
        owlrl.DeductiveClosure(owlrl.OWLRL_Semantics).expand(g)
        print(f"Reasoning done in {time.time() - t:.1f}s: {len(g)} triples now ({len(g) - explicit} inferred)")
    else:
        print("Reasoning OFF: inference queries (q10-q14) will return nothing - that is expected.")

    args.out.mkdir(parents=True, exist_ok=True)
    for qf in sorted(args.queries.glob("*.rq")):
        if qf.name.startswith("graphdb_"):
            continue
        res = g.query(qf.read_text(encoding="utf-8"))
        vars_ = [str(v) for v in res.vars]
        rows = [[("" if c is None else str(c)) for c in r] for r in res]
        with open(args.out / (qf.stem + ".csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(vars_)
            w.writerows(rows)
        print(f"\n{qf.name}: {len(rows)} row(s)   columns: {vars_}")
        for r in rows[: args.show]:
            print("   ", r)


if __name__ == "__main__":
    main()
