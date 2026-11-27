# Competency questions (CQs) - KEV-Sentinel, Iteration 1

Tags: **M** multi-hop, **I** needs inference, **A** aggregation, **F** filtering/temporal, **N** negation, **L** hard for an LLM alone.

| ID | Question | Tags | Why it matters |
|---|---|---|---|
| CQ1 | Which exploited vulnerabilities in Cisco products have a weakness that falls under the "Improper Access Control" family (CWE-284), including all of its sub-weaknesses? | M, I, L | The project's core question: crosses vendor, product, CVE and the weakness hierarchy. An LLM cannot reliably walk the hierarchy against the current catalog. |
| CQ2 | Which vendors have exploited vulnerabilities whose weakness falls under CWE-74 (Injection), and how many each? | M, A | Shows which vendors are exposed to a whole family of mistakes, not one CWE. |
| CQ3 | For each Cisco exploited vulnerability, what is the path vendor -> product -> CVE -> weakness -> parent weakness? | M | Explanation path for the later chat assistant and graph view. |
| CQ4 | Which other vendors have exploited vulnerabilities with the same weakness as Cisco's? | M | Spots shared weakness patterns across vendors. |
| CQ5 | Which advisory links support Cisco's exploited vulnerabilities under CWE-284? | M | Provenance: every answer can point to a source. |
| CQ6 | Which vulnerabilities are ransomware-linked? (class derived from the ransomware flag) | I | Reasoning-based classification, not a stored label. |
| CQ7 | What are all the ancestors of CWE-78 (OS Command Injection) up to its top-level pillar? | I | Transitive closure of the weakness hierarchy. |
| CQ8 | Which vendors does each vulnerability affect, when only products and product-vendor links are stored? | I | Derived relationship through a property chain. |
| CQ9 | Which ten vendors had the most exploited vulnerabilities added to the catalog in 2025, and how many of those have known ransomware use? | A, F, L | Counting over the current catalog is where LLMs hallucinate. |
| CQ10 | How many exploited vulnerabilities fall under each top-level CWE pillar? | A, M | Management-level view of weakness families. |
| CQ11 | Which vulnerabilities were added in 2025 and have a due date before 1 January 2026? | F | Temporal filtering on required-action deadlines. |
| CQ12 | Which products have more than 5 exploited vulnerabilities? | A | Identifies repeat-offender products. |
| CQ13 | Which exploited vulnerabilities have no recorded weakness type? | N | Finds data gaps; later iterations predict a weakness for these and label it a prediction. |
| CQ14 | Which vendors have no vulnerability with known ransomware use? | N | Negation across several hops. "Unknown" does not mean "never used". |
| CQ15 | Which weakness pillars account for the most ransomware-linked vulnerabilities? | A, M, L | Combines the hierarchy, the ransomware flag and counting. |

## Coverage check against the course requirements

| Requirement | Needed | Covered by |
|---|---|---|
| Total CQs | 12-15 | 15 |
| Multi-hop | at least 4 | CQ1, CQ2, CQ3, CQ4, CQ5, CQ10, CQ15 |
| Inference | at least 2 | CQ1, CQ6, CQ7, CQ8 |
| Aggregation / filtering | at least 2 | CQ2, CQ9, CQ10, CQ11, CQ12, CQ15 |
| Hard for an LLM alone | at least 2 | CQ1, CQ9, CQ15 |

## Why an LLM alone struggles with CQ1, CQ9 and CQ15
- The catalog changes often, so any count or list from the model's memory can be out of date.
- Counting and set operations over about 1,600 records are unreliable in free text.
- Following a multi-level hierarchy (CWE-284 and every descendant) needs the actual hierarchy data, not a guess.

## Notes for the viva
- CQ1 is answered two ways: with a property path (`q07`, no reasoner) and with inference (`q10`). Be ready to explain the difference.
- CQ13 is only the explicit negation part of the project's Q3. Predicting the missing weakness is for a later iteration.
