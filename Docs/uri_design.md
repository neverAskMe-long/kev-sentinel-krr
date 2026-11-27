# URI design

**Base for instance data:** `http://example.org/kevsentinel/data/` (prefix `kd:`)
**Ontology namespace:** `http://example.org/kevsentinel/ontology#` (prefix `kev:`)

| Resource | Pattern | Example |
|---|---|---|
| Vulnerability | `kd:vuln/<CVE-ID>` | `.../data/vuln/CVE-2024-12345` |
| Vendor | `kd:vendor/<vendor-slug>` | `.../data/vendor/cisco` |
| Product | `kd:product/<vendor-slug>/<product-slug>` | `.../data/product/cisco/ios-xe` |
| Weakness | `kd:cwe/CWE-<n>` | `.../data/cwe/CWE-284` |
| Advisory | `kd:advisory/<12-char hash of the URL>` | `.../data/advisory/3f2a9c1b7d4e` |

## Why these choices
- **Natural keys in the URI.** CVE and CWE IDs are already globally unique and stable, so people can read and type them.
- **Slug = lower-case, non-alphanumerics replaced by `-`.** "Cisco", "CISCO " and "cisco" all become `cisco`, so spelling variants merge into one node (logged in `cleaning_log.txt`).
- **Vendor inside the product URI.** Two vendors can ship a product with the same name; including the vendor stops them colliding.
- **Hash for advisories.** Advisory URLs are long and contain characters that are awkward in URIs; a short hash of the URL is stable and avoids duplicates.
- **Ontology and data kept apart.** `#` terms in the ontology namespace are schema (T-Box); `/data/` resources are instances (A-Box).
- **`example.org` is a placeholder base.** Change it in one place (`build_kg.py` and the ontology prefixes) if your team wants a different base.
