# Ontology summary (use this to explain the model at the review)

**T-Box** = the schema in `Ontology/kev_ontology.ttl`. **A-Box** = the instance data in `RDF_Knowledge_Graph/*.ttl`.

## Classes (11)
| Class | Meaning | Notes |
|---|---|---|
| `Vulnerability` | A CVE | Instances typed this way in the data |
| `ExploitedVulnerability` | Listed in CISA KEV | Subclass of Vulnerability; membership inferred via `rdfs:domain` |
| `RansomwareLinkedVulnerability` | KEV says ransomware use is Known | Defined class (`owl:hasValue`); inferred |
| `Vendor`, `Product` | Who makes it, what it is | |
| `Weakness` | A CWE entry | |
| `WeaknessPillar`, `WeaknessClass`, `WeaknessBase`, `WeaknessVariant` | CWE abstraction levels | Subclasses of Weakness |
| `Advisory` | A cited web page | Provenance |

## Object properties (9)
`affectsProduct`, `hasVendor` (functional), `hasWeakness`, `hasAdvisory`, `isChildOf`, `isParentOf` (inverse), `isDescendantOf` (transitive), `affectsVendor` (property chain), `hasWeaknessAncestor` (property chain)

## Datatype properties (9)
`cveId`, `vulnerabilityName`, `shortDescription`, `addedToKevOn`, `dueDate`, `requiredAction`, `knownRansomwareUse`, `cweId`, `advisoryUrl`

## Reasoning-enabling constructs (the course needs at least 3)
| Construct | Where | What it gives you |
|---|---|---|
| `rdfs:subClassOf` | Exploited -> Vulnerability, abstraction levels -> Weakness | Type hierarchy |
| `rdfs:subPropertyOf` | `isChildOf` under `isDescendantOf` | Direct links also count as descendant links |
| `rdfs:domain` / `rdfs:range` | Most properties | Typing of subjects and objects, e.g. inferred ExploitedVulnerability |
| `owl:TransitiveProperty` | `isDescendantOf` | Full ancestor chains |
| `owl:inverseOf` | `isChildOf` / `isParentOf` | Parent and child views from one stored link |
| `owl:propertyChainAxiom` | `affectsVendor`, `hasWeaknessAncestor` | Derived shortcuts across several hops |
| `owl:equivalentClass` + `owl:hasValue` | `RansomwareLinkedVulnerability` | Class membership from a data value |
| `owl:FunctionalProperty` | `hasVendor` | Constraint: one vendor per product |
| `owl:AllDisjointClasses` | Vulnerability, Vendor, Product, Weakness, Advisory (and the four abstraction levels) | Constraint: nothing is two of these at once |

## How to show it in Protégé at the review
1. Open `kev_ontology.ttl`. In **Entities -> Classes** show the hierarchy and click `RansomwareLinkedVulnerability` to show its equivalent-class restriction.
2. In **Object properties** click `isDescendantOf` (Transitive ticked) and `affectsVendor` (Property chain shown under its characteristics).
3. In **Data properties** show the domains and ranges.
