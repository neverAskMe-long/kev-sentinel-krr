"""
kg_qa.py - KG-grounded question answering for KEV-Sentinel (Iteration 2).

Pipeline:   question -> LLM writes SPARQL -> validate -> run on the knowledge graph
            -> retrieved rows (evidence) -> LLM writes the answer from those rows ONLY.

If the graph returns nothing, the LLM is NOT asked to answer: the app says the evidence is insufficient.
Also contains ask_llm_only() so the evaluation can ask the same model the same question WITHOUT the graph.

Configuration comes from environment variables or a .env file (see .env.example).
"""
import json
import os
import re
import time
from pathlib import Path

import requests
from rdflib import Graph
from rdflib.plugins.sparql import prepareQuery

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------------------------
def load_env(path=None):
    """Tiny .env reader (KEY=value per line). Real environment variables win."""
    path = Path(path) if path else ROOT / ".env"
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env()

GROQ_API_KEY = lambda: os.environ.get("GROQ_API_KEY", "")
GROQ_MODEL = lambda: os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")
BACKEND = lambda: os.environ.get("KG_BACKEND", "graphdb").lower()          # graphdb | local
GRAPHDB_URL = lambda: os.environ.get("GRAPHDB_URL", "http://localhost:7200/repositories/kev-sentinel")
MAX_ROWS = 60

PREFIXES = """PREFIX kev: <http://example.org/kevsentinel/ontology#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
PREFIX rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#>
PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
"""

# Terms that only exist because the reasoner derived them (never stored in the data files).
INFERRED_TERMS = ["affectsVendor", "hasWeaknessAncestor", "isDescendantOf", "isParentOf",
                  "RansomwareLinkedVulnerability", "ExploitedVulnerability"]

# ---------------------------------------------------------------------------------------------
# schema description given to the LLM (names copied from Ontology/kev_ontology.ttl)
# ---------------------------------------------------------------------------------------------
SCHEMA = """You write SPARQL 1.1 SELECT queries for a knowledge graph of CISA Known Exploited Vulnerabilities (KEV) and MITRE CWE weaknesses.

Prefixes (always declare them):
PREFIX kev: <http://example.org/kevsentinel/ontology#>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>

Classes: kev:Vulnerability, kev:ExploitedVulnerability, kev:RansomwareLinkedVulnerability (inferred),
 kev:Vendor, kev:Product, kev:Weakness (subclasses: kev:WeaknessPillar, kev:WeaknessClass, kev:WeaknessBase, kev:WeaknessVariant), kev:Advisory.

Object properties (subject -> object):
 kev:affectsProduct   Vulnerability -> Product
 kev:hasVendor        Product -> Vendor
 kev:hasWeakness      Vulnerability -> Weakness
 kev:hasAdvisory      Vulnerability -> Advisory
 kev:isChildOf        Weakness -> Weakness (direct parent in the CWE hierarchy)
 kev:isDescendantOf   Weakness -> Weakness (any depth; inferred)
 kev:affectsVendor    Vulnerability -> Vendor (inferred shortcut: affectsProduct then hasVendor)
 kev:hasWeaknessAncestor  Vulnerability -> Weakness (inferred: its weakness and every ancestor of it)
Datatype properties:
 kev:cveId (string, e.g. "CVE-2024-1234"), kev:vulnerabilityName, kev:shortDescription, kev:requiredAction (strings),
 kev:addedToKevOn (xsd:date), kev:dueDate (xsd:date), kev:knownRansomwareUse (xsd:boolean),
 kev:cweId (string, e.g. "CWE-284"), kev:advisoryUrl (xsd:anyURI).
Names: vendors, products and weaknesses have rdfs:label (display name).

Rules:
 - Do NOT guess IRIs. Match vendors/products by label, e.g.  ?vendor rdfs:label ?vl . FILTER(CONTAINS(LCASE(STR(?vl)), "cisco"))
 - Match a weakness by its ID string, e.g.  ?w kev:cweId "CWE-284" .
 - Dates: FILTER(?d < "2025-01-01"^^xsd:date). Booleans: kev:knownRansomwareUse true.
 - kev:hasWeaknessAncestor and kev:isDescendantOf NEVER include the weakness itself. To cover a CWE AND everything below it,
   use a UNION of kev:hasWeakness and kev:hasWeaknessAncestor (see the example), or the path kev:hasWeakness/kev:isChildOf*.
 - "X kev:isDescendantOf Y" means X is BELOW Y, so Y is an ancestor of X. The ancestors of weakness W are found with:  W kev:isDescendantOf ?a .
 - kev:isChildOf* (zero or more steps) includes the starting weakness itself.
 - The same product name can belong to different vendors. When counting or listing products, GROUP BY the vendor label AND the product label and return both.
 - Return readable columns (CVE ID, names, dates). Add LIMIT 40 only for plain lists. For "how many each" / "which ... and how many" questions
   return every group (no LIMIT); use LIMIT N only when the question asks for the top N.
 - If the question cannot be answered with these classes and properties (for example it is not about KEV vulnerabilities, vendors, products, weaknesses or advisories), reply with exactly: NO_QUERY
 - Output ONLY the query (or NO_QUERY), no explanation, no markdown fences."""

FEW_SHOT = [
    ("Which Fortinet vulnerabilities have a weakness at or below CWE-79 (Cross-site Scripting)?",
     """SELECT DISTINCT ?cve ?name WHERE {
  ?v kev:cveId ?cve ; kev:vulnerabilityName ?name ; kev:affectsVendor ?vendor .
  ?vendor rdfs:label ?vl . FILTER(CONTAINS(LCASE(STR(?vl)), "fortinet"))
  { ?v kev:hasWeakness ?w } UNION { ?v kev:hasWeaknessAncestor ?w }
  ?w kev:cweId "CWE-79" .
} ORDER BY ?cve LIMIT 40"""),
    ("Which five Microsoft products have the most exploited vulnerabilities, and how many each?",
     """SELECT ?vendorName ?productName (COUNT(DISTINCT ?v) AS ?n) WHERE {
  ?v kev:affectsProduct ?p .
  ?p rdfs:label ?productName ; kev:hasVendor ?vendor .
  ?vendor rdfs:label ?vendorName . FILTER(CONTAINS(LCASE(STR(?vendorName)), "microsoft"))
} GROUP BY ?vendorName ?productName ORDER BY DESC(?n) LIMIT 5"""),
    ("What is the direct parent of CWE-89?",
     """SELECT ?parentId ?parentName WHERE {
  ?w kev:cweId "CWE-89" ; kev:isChildOf ?p .
  ?p kev:cweId ?parentId ; rdfs:label ?parentName .
}"""),
    ("How many ransomware-linked vulnerabilities were added to the catalog in 2024?",
     """SELECT (COUNT(DISTINCT ?v) AS ?n) WHERE {
  ?v kev:addedToKevOn ?d ; kev:knownRansomwareUse true .
  FILTER(?d >= "2024-01-01"^^xsd:date && ?d < "2025-01-01"^^xsd:date)
}"""),
]


# ---------------------------------------------------------------------------------------------
# LLM access (Groq's OpenAI-compatible endpoint)
# ---------------------------------------------------------------------------------------------
def chat(messages, temperature=0.0, max_tokens=2000):
    key = GROQ_API_KEY()
    if not key:
        raise RuntimeError("GROQ_API_KEY is not set. Copy .env.example to .env and add your key.")
    body = {"model": GROQ_MODEL(), "messages": messages, "temperature": temperature,
            "max_tokens": max_tokens}
    if os.environ.get("GROQ_REASONING_EFFORT"):          # optional, for reasoning models such as gpt-oss
        body["reasoning_effort"] = os.environ["GROQ_REASONING_EFFORT"]
    for attempt in range(4):
        r = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {key}"},
            json=body,
            timeout=90,
        )
        if r.status_code == 429:                  # rate limit: wait and retry
            time.sleep(4 * (attempt + 1))
            continue
        if not r.ok:
            raise RuntimeError(f"Groq error {r.status_code} (model '{GROQ_MODEL()}'): {r.text[:300]}")
        text = (r.json()["choices"][0]["message"].get("content") or "").strip()
        return re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
    raise RuntimeError("Groq rate limit: try again in a minute.")


def ask_llm_only(question):
    """Condition A of the evaluation: same model, same settings, NO knowledge graph."""
    return chat([
        {"role": "system", "content": "You are a cybersecurity assistant. Answer the question as accurately as you can."},
        {"role": "user", "content": question},
    ])


# ---------------------------------------------------------------------------------------------
# step 1: question -> SPARQL
# ---------------------------------------------------------------------------------------------
def clean_sparql(text):
    text = re.sub(r"^```(?:sparql)?|```$", "", text.strip(), flags=re.M).strip()
    if "PREFIX" not in text.upper().split("SELECT")[0]:
        text = PREFIXES + text
    return text


FORBIDDEN = re.compile(r"\b(INSERT|DELETE|LOAD|CLEAR|DROP|CREATE|COPY|MOVE|ADD|SERVICE)\b", re.I)


def validate_sparql(q):
    """Return None if the query is acceptable, otherwise an error message."""
    body = re.sub(r"(?im)^\s*PREFIX.*$", "", q).strip()
    if not body.upper().startswith("SELECT"):
        return "Only SELECT queries are allowed."
    if FORBIDDEN.search(body):
        return "The query contains a forbidden keyword."
    try:
        prepareQuery(q)
    except Exception as e:                                   # syntax error
        return f"SPARQL syntax error: {e}"
    return None


def generate_sparql(question):
    msgs = [{"role": "system", "content": SCHEMA}]
    for q, s in FEW_SHOT:
        msgs += [{"role": "user", "content": q}, {"role": "assistant", "content": s}]
    msgs.append({"role": "user", "content": question})
    out = chat(msgs)
    if out.strip().upper().startswith("NO_QUERY"):
        return None, None
    q = clean_sparql(out)
    err = validate_sparql(q)
    if err:                                                   # one repair attempt
        msgs += [{"role": "assistant", "content": out},
                 {"role": "user", "content": f"That query failed: {err}\nReturn a corrected query only."}]
        q = clean_sparql(chat(msgs))
        err = validate_sparql(q)
    return q, err


# ---------------------------------------------------------------------------------------------
# step 2: run the query on the knowledge graph
# ---------------------------------------------------------------------------------------------
_local_graph = None


def _get_local_graph():
    global _local_graph
    if _local_graph is None:
        g = Graph()
        g.parse(ROOT / "Ontology" / "kev_ontology.ttl")
        for f in ("cwe_data.ttl", "kev_data.ttl"):
            g.parse(ROOT / "RDF_Knowledge_Graph" / f)
        cache = ROOT / "RDF_Knowledge_Graph" / "inferred_cache.ttl"   # created by scripts if you precompute
        if os.environ.get("LOCAL_INFERENCE", "0") == "1":
            import owlrl
            owlrl.DeductiveClosure(owlrl.OWLRL_Semantics).expand(g)
        _local_graph = g
    return _local_graph


def run_sparql(q):
    """Return (columns, rows) where rows are lists of strings."""
    if BACKEND() == "graphdb":
        r = requests.post(GRAPHDB_URL(), data={"query": q},
                          headers={"Accept": "application/sparql-results+json"}, timeout=60)
        r.raise_for_status()
        j = r.json()
        cols = j["head"]["vars"]
        rows = [[b.get(c, {}).get("value", "") for c in cols] for b in j["results"]["bindings"]]
        return cols, rows
    res = _get_local_graph().query(q)
    cols = [str(v) for v in res.vars]
    return cols, [["" if c is None else str(c) for c in row] for row in res]


def classify_knowledge(q):
    """Explicit vs inferred, decided by whether the query uses terms that exist only through reasoning."""
    used = [t for t in INFERRED_TERMS if t in q]
    return ("inferred", used) if used else ("explicit", [])


# ---------------------------------------------------------------------------------------------
# step 3: answer from the retrieved rows only
# ---------------------------------------------------------------------------------------------
ANSWER_SYSTEM = (
    "You answer questions about CISA Known Exploited Vulnerabilities using ONLY the retrieved knowledge-graph rows "
    "given by the user, together with the SPARQL query that retrieved them. Every row satisfies all the conditions "
    "in that query (for example its vendor, weakness or date filters), so you may rely on those conditions as facts "
    "about the rows. Do not use outside knowledge. Mention the CVE IDs or names from the rows. "
    "Only if the rows are empty or clearly do not relate to the question, say exactly: INSUFFICIENT EVIDENCE. Be concise."
)


def answer_from_rows(question, cols, rows, sparql=""):
    shown = rows[:MAX_ROWS]
    table = "\n".join([" | ".join(cols)] + [" | ".join(r) for r in shown])
    note = f"\n(Showing {len(shown)} of {len(rows)} rows.)" if len(rows) > len(shown) else ""
    return chat([
        {"role": "system", "content": ANSWER_SYSTEM},
        {"role": "user", "content": f"Question: {question}\n\nSPARQL query that retrieved the rows:\n{sparql}\n\nRetrieved rows:\n{table}{note}"},
    ])


# ---------------------------------------------------------------------------------------------
# the full pipeline
# ---------------------------------------------------------------------------------------------
def answer_question(question, log=True):
    out = {"question": question, "model": GROQ_MODEL(), "backend": BACKEND(), "sparql": None, "columns": [],
           "rows": [], "knowledge_type": None, "inferred_terms": [], "answer": "", "status": ""}
    try:
        q, err = generate_sparql(question)
        if q is None:
            out.update(status="no_query",
                       answer="INSUFFICIENT EVIDENCE: this question cannot be answered from the knowledge graph.")
        elif err:
            out.update(sparql=q, status="invalid_query", answer=f"INSUFFICIENT EVIDENCE: could not build a valid query ({err}).")
        else:
            out["sparql"] = q
            cols, rows = run_sparql(q)
            kt, used = classify_knowledge(q)
            out.update(columns=cols, rows=rows, knowledge_type=kt, inferred_terms=used)
            if not rows:
                out.update(status="no_rows",
                           answer="INSUFFICIENT EVIDENCE: the knowledge graph returned no matching facts, so no answer is given.")
            else:
                out.update(status="answered", answer=answer_from_rows(question, cols, rows, q))
    except Exception as e:
        out.update(status="error", answer=f"Error: {e}")
    if log:
        p = ROOT / "Results" / "app_logs"
        p.mkdir(parents=True, exist_ok=True)
        with open(p / "qa_log.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({**out, "rows": out["rows"][:MAX_ROWS], "time": time.strftime("%Y-%m-%d %H:%M:%S")}) + "\n")
    return out
