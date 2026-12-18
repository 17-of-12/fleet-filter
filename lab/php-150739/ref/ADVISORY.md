# The reference for CVE-2026-150739 - what the entry quotes, and from which file

The work-queue record (`/var/lib/fleet-filter/workqueue/CVE-2026-150739.json`, source
`candidate-review`) carries an empty `reference_code` list, so this lane has no upstream PoC repository to
vendor: the reference is the advisory text plus the measurements in `probes/`. This file is what the
entry's `source:` field points at, and it holds quotations only - the analysis lives in
`gen_store_entry.py`, whose `PROBES[].why` is where each claim is tied to a measurement.

## Sources vendored here

| file | what it is | how it was obtained |
|---|---|---|
| `NVD-CVE-2026-150739.json` | the NVD record: `vulnStatus: Awaiting Analysis`, published 2026-12-17T15:24:31.440, `sourceIdentifier: security@php.net`, `metrics: {"cvssMetricV40": [{"source": "security@php.net", "type": "Secondary", "cvssData": {"version": "4.0", "vectorString": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X", "baseScore": 8.2, "baseSeverity": "HIGH", "attackVector": "NETWORK", "attackComplexity": "HIGH", "attackRequirements": "NONE", "privilegesRequired": "NONE", "userInteraction": "NONE", "vulnConfidentialityImpact": "NONE", "vulnIntegrityImpact": "NONE", "vulnAvailabilityImpact": "HIGH", "subConfidentialityImpact": "NONE", "subIntegrityImpact": "NONE", "subAvailabilityImpact": "NONE", "exploitMaturity": "NOT_DEFINED", "confidentialityRequirement": "NOT_DEFINED", "integrityRequirement": "NOT_DEFINED", "availabilityRequirement": "NOT_DEFINED", "modifiedAttackVector": "NOT_DEFINED", "modifiedAttackComplexity": "NOT_DEFINED", "modifiedAttackRequirements": "NOT_DEFINED", "modifiedPrivilegesRequired": "NOT_DEFINED", "modifiedUserInteraction": "NOT_DEFINED", "modifiedVulnConfidentialityImpact": "NOT_DEFINED", "modifiedVulnIntegrityImpact": "NOT_DEFINED", "modifiedVulnAvailabilityImpact": "NOT_DEFINED", "modifiedSubConfidentialityImpact": "NOT_DEFINED", "modifiedSubIntegrityImpact": "NOT_DEFINED", "modifiedSubAvailabilityImpact": "NOT_DEFINED", "Safety": "NOT_DEFINED", "Automatable": "NOT_DEFINED", "Recovery": "NOT_DEFINED", "valueDensity": "NOT_DEFINED", "vulnerabilityResponseEffort": "NOT_DEFINED", "providerUrgency": "NOT_DEFINED"}}], "ssvcV203": [{"source": "134c704f-9b21-4f2e-91b3-4a467353bcc0", "ssvcData": {"timestamp": "2026-12-17T17:03:23.152131Z", "id": "CVE-2026-150739", "options": [{"exploitation": "none"}, {"automatable": "no"}, {"technicalImpact": "partial"}], "role": "CISA Coordinator", "version": "2.0.3"}}]}` | `curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-150739"` |
| `GHSA-2cjx-4p9f-p5vq.json` | the GitHub advisory record for CVE-2026-150739 | `curl -s https://api.github.com/repos/php/php-src/security/advisories/GHSA-2cjx-4p9f-p5vq` |

**Severity, and why the manifest's `cvss` is a vector and not a word.** The work-queue record has no
`cvss` field, no `cwe` field and no `severity` field (its keys are `cve`, `decision`,
`definition_of_done`, `description`, `epss` = 0.0, `kev` = false, `matched_via`, `product`, `queued_at`,
`reason`, `reference_code`, `schema`, `source`, `source_run`, `task`), and the GitHub advisory API answers
`404 Not Found` for `GHSA-2cjx-4p9f-p5vq` on both the repository and the global-advisories endpoints, so
the GHSA's own JSON cannot be quoted. NVD does publish a vector, attributed to `security@php.net` and
typed `Secondary`:

```
CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/...   baseScore 8.2, baseSeverity HIGH
```

which is the shape you expect from a description that limits impact to availability (`VA:H`, every other
impact `N`; the `...` is the block of `X`/`NOT_DEFINED` modifiers, kept verbatim in
`ref/NVD-CVE-2026-150739.json`). The manifest records that vector. The first version of this lane's
generator said "no CVSS published for this CVE" and listed `CWE-834, CWE-400`; both were readings of the
work-queue record alone, and the vendored NVD record refutes them - NVD lists **CWE-770** and **CWE-834**
(both `Secondary`) and does publish a score. The fix is in the same change that vendors the record, so the
documented number and the documented source agree before anything is shipped.

NVD also carries CISA's SSVC assessment (`ssvcV203`, CISA Coordinator, 2026-12-17):
`exploitation: none`, `automatable: no`, `technicalImpact: partial`. That is worth reading alongside the
lane's own conclusion: the fleet is *exposed* (8.4.26 in the affected range) while nothing observed is
*exploiting* this yet, which is the distinction the queue's `epss: 0.0` and `kev: false` also encode.

## The advisory description, as NVD republished it

NVD has not analysed this CVE (`vulnStatus: Awaiting Analysis`), so the text below is the php.net
advisory as republished, and it is the whole published description. The two behaviours the signature's two
variants are built from - the range's *end* being the expensive argument, and `5000000000000` being large
enough to exhaust the default limit - are the claims `probes/` measures and `PROBES[].why` cites.

```text
Unbounded loop in DateTimeZone::getTransitions() can lead to denial of service.

DateTimeZone::getTransitions() and timezone_transitions_get() compute the daylight saving transitions of a time zone year by year up to the requested end timestamp, without limiting the number of years. An application that passes a request-controlled timestamp to them for a time zone with a daylight saving rule allows an attacker to keep a PHP worker at full CPU load for hours or indefinitely, or to make it allocate memory until the hard memory limit terminates the process, which on thread-safe builds ends every request the process serves. Calls without arguments are not affected. Only availability is affected.

This issue affects PHP versions before 8.2.37, 8.3.* before 8.3.38, 8.4.* before 8.4.29, 8.5.* before 8.5.14 and 8.6.* before 8.6.1.
```

## The affected packages, as NVD lists them

```json
[
 {
  "source": "security@php.net",
  "affectedData": [
   {
    "vendor": "PHP Group",
    "product": "PHP",
    "defaultStatus": "unaffected",
    "cpes": [
     "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"
    ],
    "modules": [
     "ext-date"
    ],
    "packageURL": "pkg:software-id/php.net/php",
    "versions": [
     {
      "version": "0",
      "lessThan": "8.2.37",
      "versionType": "semver",
      "status": "affected"
     },
     {
      "version": "8.3.0",
      "lessThan": "8.3.38",
      "versionType": "semver",
      "status": "affected"
     },
     {
      "version": "8.4.0",
      "lessThan": "8.4.29",
      "versionType": "semver",
      "status": "affected"
     },
     {
      "version": "8.5.0",
      "lessThan": "8.5.14",
      "versionType": "semver",
      "status": "affected"
     },
     {
      "version": "8.6.0",
      "lessThan": "8.6.1",
      "versionType": "semver",
      "status": "affected"
     }
    ]
   }
  ]
 }
]
```

## What the reference does not establish, and where the lane gets it instead

| claim | source |
|---|---|
| affected range and fixed releases | the table above (`8.2.* < 8.2.37`, `8.3.* < 8.3.38`, `8.4.* < 8.4.29`, `8.5.* < 8.5.14`, `8.6.0`); measured here for the 8.4 branch only, because that is the branch the fleet runs |
| which argument is the expensive one | measured: `probes/cli-sweep-3arms.txt` (the same call on all three arms) and `measured.json` (the same URLs over HTTP) |
| the fix's behaviour | measured on 8.4.29 in `probes/patched.json`; the upstream patch is not vendored - the queue lists no reference code, so the lane quotes the release number rather than a commit it has not read |
| that the fleet is affected, not a hypothetical app | `config/estate.yaml` (`running: ["8.4.26"]`) and the fact that the `vuln` arm is that image, built from `Containerfile` with no patch |
