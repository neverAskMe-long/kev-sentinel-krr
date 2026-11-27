# Data cleaning and transformation (draft - complete the numbers from your own run)

## Sources

|File|Source|Downloaded on|Version / release|
|-|-|-|-|
|`Dataset/kev.json`|CISA Known Exploited Vulnerabilities catalog (JSON feed)|6th November, 2026 |<catalogVersion from the file>|
|`Dataset/cwe\_1000.csv`|MITRE CWE Research Concepts view (CWE-1000), CSV|6th November, 2026|<CWE version, from the MITRE page>|

## What `scripts/build\_kg.py` does

1. **CWE file -> `cwe\_data.ttl`**

   * Reads each weakness: ID, name, description and abstraction level (Pillar, Class, Base, Variant).
   * Types each weakness with the matching ontology class.
   * Parses the "Related Weaknesses" column and keeps only `ChildOf` relations that belong to view 1000, stored as `kev:isChildOf`.
   * Creates a bare weakness node if a parent has no row of its own.
2. **KEV file -> `kev\_data.ttl`**

   * Creates one `kev:Vulnerability` per CVE, with name, description, required action, dates and a boolean ransomware flag.
   * Creates `Vendor` and `Product` nodes and links them (`hasVendor`, `affectsProduct`).
   * Links each vulnerability to its weaknesses (`hasWeakness`).
   * Extracts advisory URLs from the `notes` field as `Advisory` nodes (`hasAdvisory`).

## Cleaning rules applied

|Issue|Rule|
|-|-|
|Vendor/product spelling and case variants|Normalized to a slug, merged into one node, original spelling kept as the label; merges are logged|
|`dateAdded` and `dueDate` as text|Converted to `xsd:date`; invalid values are skipped and logged|
|`knownRansomwareCampaignUse` as "Known"/"Unknown"|Converted to `xsd:boolean` (`true` for Known, `false` for Unknown). "Unknown" means unconfirmed, not safe|
|Weakness values such as `NVD-CWE-noinfo` or `NVD-CWE-Other`|Not valid `CWE-<n>` IDs, so treated as "no weakness recorded" and logged|
|Empty or missing `cwes`|No `hasWeakness` triple; these entries answer CQ13|
|CWE IDs in KEV that are missing from view 1000|Bare `Weakness` node created and logged|
|ChildOf relations from other CWE views|Ignored; only `VIEW ID:1000` is kept|
|Duplicate CVE entries|Merged into one node and logged|
|Notes field|Only `http(s)` URLs are extracted; other text is ignored|

## Results of your run (fill in from the script output)

* Triples: CWE 4957 + KEV 29711 = 34728 (minimum required: 500)
* Vulnerabilities 1768, vendors 291 , products 732
* Entries with no weakness 175
* Log lines in `cleaning\_log.txt`: 15

## Known limits (say these at the review)

* The KEV catalog has no version numbers, so the graph says which product is affected, not which versions.
* Due dates reflect CISA's federal requirements and are used here only as an urgency proxy.
* "Unknown" ransomware use does not mean the flaw is never used by ransomware.

