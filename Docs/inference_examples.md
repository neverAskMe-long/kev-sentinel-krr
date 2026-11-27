# Inference examples (Explicit Facts -> Rule / Schema Knowledge -> Inferred Fact)

The course needs at least 3. Here are four. **Replace the example IDs with real ones from your own GraphDB results** (the queries named below return them), and take a screenshot of each query result.

## Example 1: weakness ancestors (transitive property + subproperty)

* **Explicit facts (stored):** `CWE-78 isChildOf CWE-77`, `CWE-77 isChildOf CWE-74`, `CWE-74 isChildOf CWE-707`
* **Schema knowledge:** `isChildOf rdfs:subPropertyOf isDescendantOf`; `isDescendantOf a owl:TransitiveProperty`
* **Inferred fact (not stored):** `CWE-78 isDescendantOf CWE-74` and `CWE-78 isDescendantOf CWE-707`
* **Query:** `q13\_inference\_weakness\_ancestors.rq`
* Confirm the real chain in your own data first (q13 shows direct parents).

## Example 2: vendor of a vulnerability (property chain)

* **Explicit facts:** `CVE-X affectsProduct P`, `P hasVendor V`
* **Schema knowledge:** `affectsVendor owl:propertyChainAxiom ( affectsProduct hasVendor )`
* **Inferred fact:** `CVE-X affectsVendor V`
* **Query:** `q12\_inference\_affects\_vendor.rq`

## Example 3: ransomware-linked class (defined class with a value restriction)

* **Explicit facts:** `CVE-Y knownRansomwareUse true`
* **Schema knowledge:** `RansomwareLinkedVulnerability owl:equivalentClass \[ owl:onProperty knownRansomwareUse ; owl:hasValue true ]`
* **Inferred fact:** `CVE-Y rdf:type RansomwareLinkedVulnerability`
* **Queries:** `q11\_inference\_ransomware\_class.rq`, plus `graphdb\_explicit\_only.rq` (count 0) versus `graphdb\_inferred\_only.rq` (count > 0) to prove the type is inferred, not stored.

## Example 4: exploited type from a property domain (rdfs:domain)

* **Explicit facts:** `CVE-Z rdf:type Vulnerability` and `CVE-Z addedToKevOn 2025-03-01`
* **Schema knowledge:** `addedToKevOn rdfs:domain ExploitedVulnerability`
* **Inferred fact:** `CVE-Z rdf:type ExploitedVulnerability`
* **Query:** `q14\_inference\_exploited\_type\_count.rq` (0 with reasoning off, one per vulnerability with reasoning on)

## Bonus: one question, two ways (CQ1)

* `q07` uses a **property path** (`isChildOf\*`): works even with no reasoner.
* `q10` uses the **inferred** `hasWeaknessAncestor` and `affectsVendor`: returns nothing with reasoning off.
* Both return the same Cisco vulnerabilities. Be ready to explain when you would prefer each.

