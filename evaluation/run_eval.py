#!/usr/bin/env python3
"""
run_eval.py - Iteration 2 evaluation: LLM only (A) vs LLM + knowledge graph (B).

For each of the 10 questions in evaluation/questions.json:
  expected  = the result of the saved SPARQL query (SPARQL_Queries/<truth_query>) run on the graph
              (this ground truth does NOT use the LLM)
  A         = the LLM answers the question alone            (kg_qa.ask_llm_only)
  B         = the full pipeline: LLM writes SPARQL -> graph rows -> LLM answers from rows (kg_qa.answer_question)
The same model and temperature 0 are used in both conditions (set in .env).

An automatic 'match' score is computed to help you judge, but YOU decide correctness by reading
the answers; fill in the blank columns of evaluation/results/eval_table.csv.

Usage (project root, GraphDB running):   python evaluation/run_eval.py [results_folder_name]
"""
import csv
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))
import kg_qa  # noqa: E402

OUT = ROOT / "evaluation" / (sys.argv[1] if len(sys.argv) > 1 else "results")   # optional: folder name, e.g. results_v2
OUT.mkdir(parents=True, exist_ok=True)


def expected_from_graph(q):
    cols, rows = kg_qa.run_sparql((ROOT / "SPARQL_Queries" / q["truth_query"]).read_text(encoding="utf-8"))
    return cols, rows


def is_num(s):
    return re.fullmatch(r"-?\d+(\.\d+)?", s.strip() or "x") is not None


def auto_match(q, cols, rows, answer):
    """Share of expected items found in the answer text (a hint, not the final judgement)."""
    a = answer.lower()
    if not rows:
        return ""
    if q["mode"] == "count_rows":
        return "1.00" if str(len(rows)) in re.sub(r"(?<=\d),(?=\d)", "", a) else "0.00"
    hit = 0
    for r in rows:
        ok = r[0].lower() in a
        if ok and len(r) > 1 and is_num(r[-1]):
            ok = re.search(rf"(?<!\d){re.escape(r[-1])}(?!\d)", a) is not None
        hit += ok
    return f"{hit / len(rows):.2f}"


def summarize_expected(q, cols, rows):
    if q["mode"] == "count_rows":
        return f"{len(rows)} (rows returned by {q['truth_query']})"
    shown = "; ".join(" | ".join(r) for r in rows[:12])
    return f"{len(rows)} rows. First: {shown}" + (" ..." if len(rows) > 12 else "")


def main():
    questions = json.loads((ROOT / "evaluation" / "questions.json").read_text(encoding="utf-8"))
    raw, table = [], []
    for q in questions:
        print(f"\n{q['id']}: {q['question']}")
        cols, rows = expected_from_graph(q)
        exp = summarize_expected(q, cols, rows)
        a = kg_qa.ask_llm_only(q["question"])
        time.sleep(2)
        b = kg_qa.answer_question(q["question"], log=False)
        time.sleep(2)
        ma, mb = auto_match(q, cols, rows, a), auto_match(q, cols, rows, b["answer"])
        print(f"  expected: {exp[:100]}\n  A match={ma}   B match={mb}   B status={b['status']} rows={len(b['rows'])}")
        raw.append({"id": q["id"], "question": q["question"], "expected_columns": cols, "expected_rows": rows,
                    "llm_only": a, "kg": {k: b[k] for k in ("sparql", "columns", "rows", "knowledge_type",
                                                              "inferred_terms", "answer", "status")},
                    "model": b["model"]})
        table.append({
            "ID": q["id"], "CQ": q["cq"], "Tags": q["tags"], "Question": q["question"],
            "Expected answer (from graph)": exp, "A: LLM only": a, "B: KG-grounded": b["answer"],
            "B rows retrieved": len(b["rows"]), "B knowledge type": b["knowledge_type"] or "",
            "B generated SPARQL": b["sparql"] or "",
            "Auto-match A": ma, "Auto-match B": mb,
            "Correct A (Yes/No)": "", "Correct B (Yes/No)": "",
            "Unsupported or hallucinated claims in A": "", "Unsupported claims in B": "",
            "Evidence available A": "No", "Evidence available B": "Yes" if b["rows"] else "No",
            "Notes": "",
        })
    (OUT / "eval_raw.json").write_text(json.dumps(raw, indent=2, ensure_ascii=False), encoding="utf-8")
    with open(OUT / "eval_table.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(table[0].keys()))
        w.writeheader()
        w.writerows(table)
    print(f"\nSaved {OUT / 'eval_raw.json'} and {OUT / 'eval_table.csv'}")


if __name__ == "__main__":
    main()