# AI-3001 Iteration 1 starter kit - KEV-Sentinel

Goal of this iteration: a working RDF knowledge graph, a designed ontology, 8+ SPARQL queries and 3+ demonstrated inferences, loaded in GraphDB. Due **15 November 2026**.

> AI tools are allowed, but every member must be able to run, explain and defend every file here at the review. Read the "Be ready to explain" section at the end. Declare AI use in your report.

## What is in this folder
| Folder / file | What it is |
|---|---|
| `Dataset/` | Put `kev.json` and `cwe_1000.csv` here (your originals) |
| `Ontology/kev_ontology.ttl` | The T-Box. Open it in Protégé |
| `scripts/build_kg.py` | Converts the two datasets into RDF/Turtle |
| `scripts/run_queries_local.py` | Runs all queries without GraphDB (checking and results CSVs) |
| `RDF_Knowledge_Graph/` | Output of the build script goes here |
| `SPARQL_Queries/` | 20 queries (`q01`-`q20`) + 2 GraphDB-only files |
| `Docs/` | Competency questions, CQ-to-KG mapping, URI design, cleaning notes, inference examples, ontology summary |
| `Report/` | Progress report template |
| `Results/`, `Visualization/` | Fill these as you go |
| `sample/` | **Invented** 15-entry test data. Only for checking the pipeline. Never submit it as your dataset |

## Step 0: install (once)
1. Python 3.10 or newer: check with `python --version`.
2. `pip install rdflib owlrl`
3. Protégé Desktop 5.6.x and GraphDB Free (see the install notes in our chat).

## Step 1: smoke test on the sample (2 minutes)
From this folder:
```
python scripts/build_kg.py --kev sample/kev_sample.json --cwe sample/cwe_1000_sample.csv --out sample_out
python scripts/run_queries_local.py --inference --data sample_out/cwe_data.ttl sample_out/kev_data.ttl --ontology Ontology/kev_ontology.ttl --queries SPARQL_Queries --out sample_results
```
If this prints query results, your Python setup works. (Delete `sample_out` and `sample_results` afterwards.)

## Step 2: prepare the real data
1. Put `kev.json` and the **real** extracted `cwe_1000.csv` in `Dataset/`.
2. Open `kev.json` in VS Code: confirm it has a top-level `"vulnerabilities"` list and that entries contain a `"cwes"` field.
3. Open `cwe_1000.csv` in VS Code (not WPS): confirm the header contains `CWE-ID`, `Name`, `Weakness Abstraction`, `Related Weaknesses`, and that the Related Weaknesses cells look like `::NATURE:ChildOf:CWE ID:707:VIEW ID:1000:ORDINAL:Primary::`.
   If a column name differs, `build_kg.py` prints the columns it found: adjust the names near the top of `load_cwe`.

## Step 3: build the knowledge graph
```
python scripts/build_kg.py --kev Dataset/kev.json --cwe Dataset/cwe_1000.csv --out RDF_Knowledge_Graph
```
- You get `cwe_data.ttl`, `kev_data.ttl` and `cleaning_log.txt`.
- The summary prints the triple count (the course needs at least 500; expect well over 10,000).
- Read `cleaning_log.txt` and copy the numbers into `Docs/data_cleaning_and_transformation.md`.
- If it prints "WARNING: no ChildOf relations for view 1000", your CWE file is not the Research Concepts view or the column format differs. Stop and check before continuing.

## Step 4: ontology in Protégé
1. Open `Ontology/kev_ontology.ttl`.
2. Walk through `Docs/ontology_summary.md` so you can show classes, properties, the transitive property, the property chains and the defined class.
3. Take screenshots for your report. If your team wants changes, edit in Protégé and save as Turtle (keep the same file name).
4. Optional: load `cwe_data.ttl` and `kev_data.ttl` into Protégé to show instances (it can be slow with the full data).

## Step 5: GraphDB
1. Start GraphDB Free and open the Workbench (usually http://localhost:7200).
2. **Setup -> Repositories -> Create new repository -> GraphDB repository.**
   - Repository ID: `kev-sentinel`
   - **Ruleset: OWL2-RL** (if your version offers "OWL2-RL (Optimized)", that works too).
   - Leave the other settings as they are, then Create, then make it the active repository.
   - The ruleset must be chosen now. Changing it later means reloading the data.
3. **Import -> Upload RDF files:** select `Ontology/kev_ontology.ttl`, `RDF_Knowledge_Graph/cwe_data.ttl` and `RDF_Knowledge_Graph/kev_data.ttl`, and import into the default graph.
4. **Verify the import** in the SPARQL tab:
   - `SELECT (COUNT(*) AS ?n) WHERE { ?s ?p ?o }` should be larger than your explicit triple count (the difference is inferred triples).
   - `SELECT * WHERE { ?v a <http://example.org/kevsentinel/ontology#Vulnerability> } LIMIT 10` should list CVEs.
5. **Visualization:** Explore -> Visual graph, search for a vulnerability URI such as `http://example.org/kevsentinel/data/vuln/CVE-XXXX-XXXX`, expand its vendor, product and weakness nodes, and screenshot it into `Visualization/`.

## Step 6: run the queries
1. In the GraphDB SPARQL tab, paste each file from `SPARQL_Queries/` and run it.
2. Save the result of each (download CSV, or screenshot) into `Results/`.
3. Check before the review:
   - `q01`-`q09`, `q15`-`q20` work from stored data and property paths.
   - `q10`-`q14` depend on reasoning. They must return rows in GraphDB.
   - `q15` uses "more than 5": lower it if you get no rows.
   - In `q07`, `q10`, `q16`, `q17` the vendor `cisco` URI is built by the slug rule. Confirm it exists (query `q01` should return rows); if the vendor spelling in the real data differs, change the URI.
   - `q19` uses CWE-74 and `q13` uses CWE-78. Confirm these IDs exist in your CWE file.
4. Optional local cross-check (slow on full data because of the reasoner):
   ```
   python scripts/run_queries_local.py --inference --data RDF_Knowledge_Graph/cwe_data.ttl RDF_Knowledge_Graph/kev_data.ttl --ontology Ontology/kev_ontology.ttl --queries SPARQL_Queries --out Results
   ```

## Step 7: prove inference (needed for the review)
1. Run `q11` (ransomware-linked vulnerabilities).
2. Run `graphdb_explicit_only.rq` (expect 0) and `graphdb_inferred_only.rq` (expect more than 0). This shows the facts are inferred, not stored.
3. Fill in `Docs/inference_examples.md` with real IDs and screenshots.

## Step 8: finish and submit
1. Fill in `Report/progress_report_template.md` (members, completed and incomplete work, issues, contributions).
2. Check every deliverable:
   - [ ] 12-15 competency questions + mapping table (`Docs/`)
   - [ ] Ontology file + RDF Turtle files
   - [ ] Original datasets + cleaning description
   - [ ] 500+ triples (script summary)
   - [ ] Visualization + URI design explanation
   - [ ] 8+ SPARQL queries with outputs
   - [ ] 3+ inference examples (Explicit -> Rule -> Inferred)
   - [ ] Progress report
3. Rename the folder to `AI3001_Iteration1_TeamName`, remove `sample/` (and `sample_out`, `sample_results` if you made them), zip it as `AI3001_Iteration1_TeamName.zip`, and upload to Google Classroom.

## Troubleshooting
| Problem | Fix |
|---|---|
| `could not find column(s)` from `build_kg.py` | Open the CSV header in VS Code and adjust the names |
| CWE file looks like a zip or opens as garbage | It is still the `.zip`: rename to `.zip`, extract, use the inner `1000.csv` |
| `q10`-`q14` return no rows in GraphDB | Repository was created without OWL2-RL: recreate it with that ruleset and re-import |
| `q07` returns nothing for Cisco | The vendor URI differs: run `q01` or look in `kev_data.ttl` for the vendor slug |
| Local run with `--inference` is very slow | Normal on full data. Use GraphDB for the real run |

## Be ready to explain (viva checklist)
- Why `isChildOf` is stored but `isDescendantOf` is inferred, and what "transitive" means.
- What a property chain is (`affectsVendor`) and why it saves you a join.
- Why `RansomwareLinkedVulnerability` is never stored, and why "Unknown" is not "No".
- The difference between `q07` (property path) and `q10` (inference) for CQ1.
- How the build script handles missing weaknesses and why that matters for CQ13.
- The limits of the data: no version numbers, federal due dates.
