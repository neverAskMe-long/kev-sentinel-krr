#!/usr/bin/env python3
"""
link_prediction.py - Iteration 2, Option A: link prediction (KG completion) for KEV-Sentinel.

Task: hide some kev:hasWeakness links (vulnerability -> CWE), train a knowledge-graph embedding
model (PyKEEN, default DistMult) on the rest, then check whether the model ranks the hidden
weakness near the top. Finally, predict weaknesses for vulnerabilities that have none.

Everything the model outputs is a PREDICTION, not a stored or logically inferred fact.

Usage (from the project root):
  python reasoning/link_prediction.py \
      --data RDF_Knowledge_Graph/cwe_data.ttl RDF_Knowledge_Graph/kev_data.ttl \
      --out Results/reasoning

Outputs in --out:
  metrics.csv / metrics.json        Hits@1/3/10 and MRR for the model and two baselines
  test_examples.csv                 hidden true weakness vs the model's top-3 for each test link
  predictions_no_weakness.csv       top-3 PREDICTED weaknesses for vulnerabilities with none
"""
import argparse
import csv
import json
import random
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import torch
from pykeen.pipeline import pipeline
from pykeen.triples import TriplesFactory
from rdflib import Graph, Namespace, RDF, RDFS, URIRef

KEV = Namespace("http://example.org/kevsentinel/ontology#")

# Relations used for training. hasWeakness is the one we hide and predict.
RELATIONS = {
    "affectsProduct": KEV.affectsProduct,
    "hasVendor": KEV.hasVendor,
    "isChildOf": KEV.isChildOf,
    "hasWeakness": KEV.hasWeakness,
}


def load_triples(paths):
    g = Graph()
    for p in paths:
        g.parse(p)
    triples = []
    for name, pred in RELATIONS.items():
        for s, o in g.subject_objects(pred):
            if isinstance(s, URIRef) and isinstance(o, URIRef):
                triples.append((str(s), name, str(o)))
    # add the vendor shortcut (the same affectsProduct -> hasVendor chain the ontology infers)
    prod_vendor = {s: o for _, s, o in [(0, a, b) for a, n, b in triples if n == "hasVendor"]}
    for s, n, o in list(triples):
        if n == "affectsProduct" and o in prod_vendor:
            triples.append((s, "affectsVendor", prod_vendor[o]))
    labels = {str(s): str(o) for s, o in g.subject_objects(RDFS.label)}
    vulns = {str(s) for s in g.subjects(RDF.type, KEV.Vulnerability)}
    return triples, labels, vulns


def ranks_for(score_fn, tests, cand_ids, known_by_head, ent2id):
    """Filtered rank of the true CWE among all CWE candidates (1 = best)."""
    out = []
    cand = torch.tensor(cand_ids)
    for h, t in tests:
        scores = score_fn(h)[cand].clone()
        true_pos = (cand == t).nonzero().item()
        true_score = scores[true_pos].item()
        # filtered setting: ignore other weaknesses already known to be true for this vulnerability
        for other in known_by_head[h]:
            if other != t:
                idx = (cand == other).nonzero()
                if len(idx):
                    scores[idx.item()] = -float("inf")
        out.append(int((scores > true_score).sum().item()) + 1)
    return out


def summarize(ranks):
    r = np.array(ranks, dtype=float)
    return {
        "Hits@1": float((r <= 1).mean()),
        "Hits@3": float((r <= 3).mean()),
        "Hits@10": float((r <= 10).mean()),
        "MRR": float((1.0 / r).mean()),
        "n_test_links": int(len(r)),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", nargs="+", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--model", default="DistMult", help="any PyKEEN model name, e.g. TransE, ComplEx, DistMult")
    ap.add_argument("--dim", type=int, default=64)
    ap.add_argument("--epochs", type=int, default=150)
    ap.add_argument("--lr", type=float, default=0.01)
    ap.add_argument("--negs", type=int, default=20, help="negative samples per positive")
    ap.add_argument("--test-frac", type=float, default=0.15)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    random.seed(args.seed)
    np.random.seed(args.seed)
    torch.manual_seed(args.seed)

    triples, labels, vulns = load_triples(args.data)
    weak = [t for t in triples if t[1] == "hasWeakness"]
    other = [t for t in triples if t[1] != "hasWeakness"]
    print(f"Loaded {len(triples)} triples ({len(weak)} hasWeakness links, {len(other)} structural links)")

    # --- split ONLY the hasWeakness links; structural links stay in training ---------------------
    random.shuffle(weak)
    n_test = max(1, int(len(weak) * args.test_frac))
    test_w, train_w = weak[:n_test], weak[n_test:]
    train_all = other + train_w
    train_tf = TriplesFactory.from_labeled_triples(np.array(train_all, dtype=str))
    e2i, r2i = train_tf.entity_to_id, train_tf.relation_to_id

    # drop test links whose entities never appear in training (cannot be scored)
    usable = [t for t in test_w if t[0] in e2i and t[2] in e2i]
    print(f"Hidden test links: {len(test_w)} (scorable: {len(usable)}); training links: {len(train_all)}")
    if not usable:
        raise SystemExit("No scorable test links - check the data.")

    # --- train ------------------------------------------------------------------------------------
    result = pipeline(
        training=train_tf,
        testing=TriplesFactory.from_labeled_triples(np.array(usable, dtype=str), entity_to_id=e2i, relation_to_id=r2i),
        model=args.model,
        model_kwargs=dict(embedding_dim=args.dim),
        training_kwargs=dict(num_epochs=args.epochs, batch_size=256, use_tqdm=False),
        optimizer_kwargs=dict(lr=args.lr),
        negative_sampler_kwargs=dict(num_negs_per_pos=args.negs),
        random_seed=args.seed,
        device="cpu",
    )
    model = result.model.eval()
    rel_id = r2i["hasWeakness"]
    i2e = {v: k for k, v in e2i.items()}

    cwe_ids = sorted(i for e, i in e2i.items() if "/cwe/" in e)

    def score_tails(h):
        hr = torch.tensor([[h, rel_id]])
        with torch.no_grad():
            return model.score_t(hr)[0]

    # --- filtered ranking among CWE candidates only ---------------------------------------------
    known = defaultdict(set)  # every weakness we know is true for each vulnerability (train + test)
    for h, _, t in weak:
        if h in e2i and t in e2i:
            known[e2i[h]].add(e2i[t])
    tests = [(e2i[h], e2i[t]) for h, _, t in usable]
    model_ranks = ranks_for(score_tails, tests, cwe_ids, known, e2i)

    # baseline 1: always rank weaknesses by how often they appear in the training links
    freq = Counter(e2i[t] for _, _, t in train_w if t in e2i)
    pop = torch.zeros(len(e2i))
    for k, v in freq.items():
        pop[k] = v
    pop_ranks = ranks_for(lambda h: pop, tests, cwe_ids, known, e2i)

    # baseline: "same product / same vendor" evidence. Counts the weaknesses of OTHER vulnerabilities
    # that hit the same product (weight 3) or the same vendor (weight 1); popularity breaks ties.
    prod_of = {}
    for h, n, o in other:
        if n == "affectsProduct" and h in e2i and o in e2i:
            prod_of[e2i[h]] = e2i[o]
    vend_of = {}
    for h, n, o in other:
        if n == "hasVendor" and h in e2i and o in e2i:
            vend_of[e2i[h]] = e2i[o]
    by_prod, by_vend = defaultdict(Counter), defaultdict(Counter)
    for h, _, o in train_w:
        if h in e2i and o in e2i and e2i[h] in prod_of:
            by_prod[prod_of[e2i[h]]][e2i[o]] += 1
            by_vend[vend_of.get(prod_of[e2i[h]])][e2i[o]] += 1

    def neighbour_scores(h):
        s = pop.clone() * 1e-4
        pr = prod_of.get(h)
        for k, v in by_prod.get(pr, {}).items():
            s[k] += 3 * v
        for k, v in by_vend.get(vend_of.get(pr), {}).items():
            s[k] += v
        return s

    nb_ranks = ranks_for(neighbour_scores, tests, cwe_ids, known, e2i)

    # hybrid (rule + embedding): the rule's evidence counts decide the order; the embedding score,
    # rescaled to 0..1 over the CWE candidates, only separates candidates the rule cannot tell apart.
    cand_t = torch.tensor(cwe_ids)

    def hybrid_scores(h):
        emb = score_tails(h)
        sub = emb[cand_t]
        scaled = torch.zeros(len(e2i))
        scaled[cand_t] = (sub - sub.min()) / (sub.max() - sub.min() + 1e-9)
        return neighbour_scores(h) + 0.9 * scaled

    hy_ranks = ranks_for(hybrid_scores, tests, cwe_ids, known, e2i)

    # baseline 2: random order (expected values, averaged over 20 shuffles)
    g = torch.Generator().manual_seed(args.seed)
    rnd_all = []
    for _ in range(20):
        rnd = torch.rand(len(e2i), generator=g)
        rnd_all.append(ranks_for(lambda h: rnd, tests, cwe_ids, known, e2i))
    rnd_ranks = [r for run in rnd_all for r in run]

    metrics = {
        args.model: summarize(model_ranks),
        "Popularity baseline": summarize(pop_ranks),
        "Same product/vendor rule": summarize(nb_ranks),
        "Hybrid (rule + embedding)": summarize(hy_ranks),
        "Random baseline": summarize(rnd_ranks),
    }
    metrics["setup"] = {
        "model": args.model, "embedding_dim": args.dim, "epochs": args.epochs, "seed": args.seed,
        "training_links": len(train_all), "candidates": len(cwe_ids),
        "note": "Filtered ranking among CWE nodes only; test links are hidden hasWeakness links.",
    }
    (args.out / "metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    with open(args.out / "metrics.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["method", "Hits@1", "Hits@3", "Hits@10", "MRR", "n_test_links"])
        for name in (args.model, "Popularity baseline", "Same product/vendor rule", "Hybrid (rule + embedding)", "Random baseline"):
            m = metrics[name]
            w.writerow([name, f"{m['Hits@1']:.3f}", f"{m['Hits@3']:.3f}", f"{m['Hits@10']:.3f}", f"{m['MRR']:.3f}", m["n_test_links"]])
    print("\n=== Evaluation on HIDDEN links (higher is better) ===")
    print(open(args.out / "metrics.csv", encoding="utf-8").read())

    def top_k(h, k=3, exclude=()):
        s = score_tails(h)[torch.tensor(cwe_ids)].clone()
        for ex in exclude:
            idx = (torch.tensor(cwe_ids) == ex).nonzero()
            if len(idx):
                s[idx.item()] = -float("inf")
        vals, idx = torch.topk(s, k)
        return [(i2e[cwe_ids[i]], float(v)) for v, i in zip(vals, idx)]

    def cwe_name(iri):
        return labels.get(iri, "")

    # --- examples on the hidden links ---------------------------------------------------------
    with open(args.out / "test_examples.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["vulnerability", "hidden_true_weakness", "true_rank", "pred1", "pred2", "pred3", "status"])
        for (h, t), rk in zip(tests, model_ranks):
            tops = top_k(h, 3, exclude=[o for o in known[h] if o != t])
            w.writerow([i2e[h].rsplit("/", 1)[-1], i2e[t].rsplit("/", 1)[-1], rk]
                       + [f"{p.rsplit('/', 1)[-1]} ({s:.2f})" for p, s in tops]
                       + ["PREDICTION compared with a hidden true link"])

    # --- predict for vulnerabilities that have no weakness at all --------------------------------
    has_any = {h for h, _, _ in weak}
    todo = sorted(v for v in vulns if v not in has_any and v in e2i)
    with open(args.out / "predictions_no_weakness.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["vulnerability", "rank", "predicted_weakness", "weakness_name", "model_score", "label"])
        for v in todo:
            for r, (p, s) in enumerate(top_k(e2i[v], 3), 1):
                w.writerow([v.rsplit("/", 1)[-1], r, p.rsplit("/", 1)[-1], cwe_name(p), f"{s:.3f}",
                            "PREDICTED (not a verified or inferred fact)"])
    print(f"Wrote predictions for {len(todo)} vulnerabilities without a weakness -> {args.out}")


if __name__ == "__main__":
    main()