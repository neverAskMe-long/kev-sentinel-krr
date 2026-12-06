# KEV-Sentinel: names cheat sheet for writing SPARQL

Keep this open next to `Visualization/kev_sentinel_tbox_diagram.png` while you write queries.

## 1. Paste these two lines at the top of every query

```sparql
PREFIX kev:  <http://example.org/kevsentinel/ontology#>
PREFIX kd:   <http://example.org/kevsentinel/data/>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
PREFIX xsd:  <http://www.w3.org/2001/XMLSchema#>
```

- `kev:` = the **words** of the schema (classes and properties).
- `kd:` = the **actual things** (one particular CVE, vendor, CWE...).

## 2. Classes (kinds of things): 11

| Write this | Means | Stored or inferred |
|---|---|---|
| `kev:Vulnerability` | one CVE (a bug) | stored |
| `kev:ExploitedVulnerability` | bug on the KEV list | inferred (all 1,768) |
| `kev:RansomwareLinkedVulnerability` | bug known to be used in ransomware | inferred (361) |
| `kev:Vendor` | company | stored |
| `kev:Product` | affected software | stored |
| `kev:Weakness` | a CWE (type of mistake) | stored |
| `kev:WeaknessPillar` / `WeaknessClass` / `WeaknessBase` / `WeaknessVariant` | the 4 levels of a CWE (Pillar is the most general) | stored |
| `kev:Advisory` | a web page about a bug | stored |

## 3. Links between things (object properties): 9

| Write this | Direction | Stored or inferred |
|---|---|---|
| `kev:affectsProduct` | Vulnerability -> Product | stored |
| `kev:hasVendor` | Product -> Vendor | stored |
| `kev:hasWeakness` | Vulnerability -> Weakness | stored |
| `kev:hasAdvisory` | Vulnerability -> Advisory | stored |
| `kev:isChildOf` | Weakness -> its direct **parent** Weakness | stored |
| `kev:isParentOf` | Weakness -> its direct child | inferred |
| `kev:isDescendantOf` | Weakness -> **any** ancestor (not itself) | inferred |
| `kev:affectsVendor` | Vulnerability -> Vendor (shortcut) | inferred |
| `kev:hasWeaknessAncestor` | Vulnerability -> any ancestor of its weakness (**not** the weakness itself) | inferred |

Careful: `isChildOf` points **up** to the parent. "CWE-78 `isChildOf` CWE-77" means CWE-77 is the parent.

## 4. Plain values (data properties): 9

| Write this | On | Type |
|---|---|---|
| `kev:cveId` | Vulnerability | text, e.g. "CVE-2023-20198" |
| `kev:vulnerabilityName` | Vulnerability | text |
| `kev:shortDescription` | Vulnerability | text |
| `kev:requiredAction` | Vulnerability | text |
| `kev:addedToKevOn` | Vulnerability | date |
| `kev:dueDate` | Vulnerability | date |
| `kev:knownRansomwareUse` | Vulnerability | true / false |
| `kev:cweId` | Weakness | text, e.g. "CWE-284" |
| `kev:advisoryUrl` | Advisory | web address |

Names of vendors, products and weaknesses are stored as `rdfs:label`.

## 5. How to write the name of one specific thing

| Thing | Write |
|---|---|
| Cisco | `<http://example.org/kevsentinel/data/vendor/cisco>` or `kd:vendor/cisco` |
| CWE-284 | `<http://example.org/kevsentinel/data/cwe/CWE-284>` |
| A CVE | `<http://example.org/kevsentinel/data/vuln/CVE-2023-20198>` |
| A product | `<http://example.org/kevsentinel/data/product/cisco/ios-xe>` |

Not sure of the exact address? Do not guess. Find the thing by its label or ID instead:

```sparql
?w kev:cweId "CWE-284" .                                   # a weakness by its ID
?v kev:vulnerabilityName ?name .                           # then filter by text
?vendor rdfs:label ?vl . FILTER(CONTAINS(LCASE(STR(?vl)), "cisco"))   # a vendor by name
```

## 6. Ready-made recipes (copy and change)

**A. Count something**
```sparql
SELECT (COUNT(DISTINCT ?v) AS ?n) WHERE { ?v kev:knownRansomwareUse true . }
```
Expected: 361.

**B. Vendor of a vulnerability (needs reasoning)**
```sparql
SELECT ?cve ?vl WHERE {
  ?v kev:cveId ?cve ; kev:affectsVendor ?vendor .
  ?vendor rdfs:label ?vl .
} LIMIT 20
```

**C. Everything under one weakness family (includes the weakness itself)**
```sparql
SELECT DISTINCT ?cve WHERE {
  ?v kev:cveId ?cve .
  { ?v kev:hasWeaknessAncestor ?w } UNION { ?v kev:hasWeakness ?w }
  ?w kev:cweId "CWE-284" .
}
```
The UNION is needed because `hasWeaknessAncestor` never includes the weakness itself.

**D. Ancestors of one weakness**
```sparql
SELECT ?anc ?ancId WHERE {
  ?w kev:cweId "CWE-78" ; kev:isDescendantOf ?anc .
  ?anc kev:cweId ?ancId .
}
```
Expected: CWE-77, CWE-74, CWE-707.

**E. Things that do NOT have something**
```sparql
SELECT ?cve WHERE {
  ?v kev:cveId ?cve .
  FILTER NOT EXISTS { ?v kev:hasWeakness ?w }
}
```
Expected: 175 rows.

**F. Filter by date**
```sparql
SELECT ?cve ?due WHERE {
  ?v kev:cveId ?cve ; kev:addedToKevOn ?a ; kev:dueDate ?due .
  FILTER(?a >= "2025-01-01"^^xsd:date && ?a < "2026-01-01"^^xsd:date)
}
```

**G. Group and count**
```sparql
SELECT ?vl (COUNT(DISTINCT ?v) AS ?n) WHERE {
  ?v kev:affectsVendor ?vendor . ?vendor rdfs:label ?vl .
} GROUP BY ?vl ORDER BY DESC(?n) LIMIT 10
```

## 7. Fast checklist when a query returns nothing

1. Did you add the PREFIX lines?
2. Is the name spelled exactly like the table above (capital letters matter)?
3. Did you use an inferred property (`affectsVendor`, `hasWeaknessAncestor`, `isDescendantOf`, ...)? Then GraphDB must be using the repository with the **OWL2-RL** ruleset and the 3 files must be imported.
4. Is the arrow direction right? (`isChildOf` goes **up** to the parent.)
5. Is the text exactly right? Weakness IDs are written like `"CWE-284"`, with the quotes and the dash.
