
---

# Iteration 2: knowledge-grounded intelligent system

Iteration 2 adds two things on top of the Iteration 1 knowledge graph: a **modern KG reasoning component** (link prediction) and a **knowledge-grounded question-answering app** (an LLM that answers only from facts retrieved from the graph), plus an **evaluation** of LLM-only against LLM + knowledge graph.

## What was added

| Folder / file | What it does |
|---|---|
| `reasoning/link_prediction.py` | **Option A (link prediction)** with a hybrid comparison. Hides 15% of the `kev:hasWeakness` links, trains an embedding model (PyKEEN, DistMult by default), and measures how well it recovers the hidden links (Hits@1/3/10, MRR). Compares against a popularity baseline, a "same product/vendor" rule, a hybrid (rule + embedding) and a random baseline. Also writes **predicted** weaknesses for the 175 vulnerabilities that have none. |
| `app/kg_qa.py` | The question-answering logic: question → LLM writes SPARQL → validation → query on GraphDB → retrieved rows → LLM answers from those rows only. Contains **all prompts** (`SCHEMA`, `FEW_SHOT`, `ANSWER_SYSTEM`) and the LLM retrieval code. If the graph returns nothing, or the question is outside the graph's scope, it answers `INSUFFICIENT EVIDENCE` and does not call the LLM for an answer. |
| `app/app.py` | Streamlit screen: shows the generated SPARQL, the retrieved evidence (labelled explicit or inferred) and the generated answer. |
| `evaluation/run_eval.py`, `evaluation/questions.json` | Asks 10 competency questions in two conditions (A: LLM only, B: LLM + graph) with the same model and temperature 0; computes the expected answer from the saved SPARQL queries on GraphDB. |
| `evaluation/results_v1_baseline/`, `evaluation/results_v2/` | Raw outputs (`eval_raw.json`) and the judged tables (`eval_table_judged.csv`) for the first run and the run after the prompt fix. |
| `Results/reasoning/` | `metrics.csv`, `metrics.json`, `test_examples.csv`, `predictions_no_weakness.csv` (all labelled PREDICTED). `Results/reasoning_transe/` and `Results/reasoning_dim128/` are tuning experiments. |
| `Docs/explainability_examples.md` | Explainability examples that label each part as EXPLICIT, INFERRED, GENERATED TEXT or PREDICTED. |
| `.env.example` | Sample configuration without credentials. |

## Prerequisites

- Python 3.10 or newer (developed on 3.13)
- GraphDB Free with the repository **`kev-sentinel`** (ruleset **OWL2-RL**) containing `Ontology/kev_ontology.ttl`, `RDF_Knowledge_Graph/cwe_data.ttl` and `RDF_Knowledge_Graph/kev_data.ttl` (see the Iteration 1 sections above)
- A free Groq API key (console.groq.com → API Keys)

## Setup

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

`requirements.txt` includes `rdflib`, `owlrl`, `pykeen`, `torch`, `streamlit`, `pandas` and `requests`.

**Configuration.** Copy `.env.example` to `.env` and fill in your own values. The real `.env` is in `.gitignore` and must never be committed.

```
GROQ_API_KEY=your_key_here
GROQ_MODEL=openai/gpt-oss-120b
GROQ_REASONING_EFFORT=low
GRAPHDB_URL=http://localhost:7200/repositories/kev-sentinel
```

Check which models your key can use before setting `GROQ_MODEL`; model names change over time.

## Data preparation

The Iteration 1 steps are unchanged: place `Dataset/kev.json` and `Dataset/cwe_1000.csv`, run `python_scripts/build_kg.py` to create the Turtle files in `RDF_Knowledge_Graph/`, then import the ontology and both data files into the GraphDB repository (`kev-sentinel`, ruleset OWL2-RL). Verify with `SPARQL_queries/q14_inference_exploited_type_count.rq` (expect 1768) and `q08_negation_no_weakness.rq` (expect 175 rows). Data snapshot: downloaded 6 November 2026.

## Running the Iteration 2 components

GraphDB must be running for the app and the evaluation (not for the reasoning script).

**1. Link prediction (reasoning).**

```powershell
python reasoning/link_prediction.py --data RDF_Knowledge_Graph/cwe_data.ttl RDF_Knowledge_Graph/kev_data.ttl --out Results/reasoning
```

Options: `--model DistMult|TransE|ComplEx`, `--dim`, `--epochs`, `--seed`. Takes a few minutes on CPU.

**2. Question-answering app.**

```powershell
streamlit run app/app.py
```

Opens at `http://localhost:8501`. The sidebar shows the backend, the LLM and whether a key is set.

**3. Evaluation (LLM only vs LLM + knowledge graph).**

```powershell
python evaluation/run_eval.py results_v2
```

Writes `evaluation/results_v2/eval_raw.json` and `eval_table.csv`. The `Correct A/B`, hallucination and notes columns are judged by hand.

## Results in brief (real runs)

**Link prediction** on 258 hidden `hasWeakness` links:

| Method | Hits@10 | MRR |
|---|---|---|
| Same product/vendor rule | 0.550 | 0.323 |
| Hybrid (rule + embedding) | 0.469 | 0.285 |
| Popularity baseline | 0.457 | 0.177 |
| DistMult (dim 64, 150 epochs) | 0.233 | 0.110 |
| Random | 0.016 | 0.008 |

The embedding model beats random but not the simple baselines. The predictions for vulnerabilities without a weakness are **predictions, not verified or inferred facts**.

**Evaluation** (10 competency questions, same LLM in both conditions): LLM only 0/10 correct; LLM + graph 4/10 in the first run and 7/10 after fixing the query-writing instructions. Failures are documented in `evaluation/results_v1_baseline/` and `evaluation/results_v2/`.

## Limitations (Iteration 2)

- Link prediction is weak on this graph: most vulnerabilities connect only to a product and a vendor, which gives the embedding little to learn from.
- The app's answers are only as good as the SPARQL the LLM writes. In the evaluation, three questions (CQ-01, CQ-02, CQ-06) still failed because the generated queries excluded the weakness itself or miscounted. The answer step trusts the retrieved rows.
- The explicit/inferred label is decided by which terms the query uses, not per row.
- The prompts were adjusted after the first evaluation run; the first run's prompt examples overlapped two evaluation questions (CQ-01, CQ-03). Both runs are kept for transparency.
- The demonstration of the running application is given live at the review.

## Repository and submission information

- **Repository:** `https://github.com/neverAskMe-long/kev-sentinel-krr` (private; instructor access granted via collaborator invitation)
