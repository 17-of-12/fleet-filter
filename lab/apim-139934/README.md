# `lab/apim-139934` — the Azure API Management (Classic) victim

Six files, one victim pair. Everything here exists to answer one question honestly: *what would an
unauthenticated caller actually receive from an affected APIM instance, and can we show that the
gateway withholds it?* Microsoft's advisory does not say (`"Incorrect authorization in Azure API
Management allows an unauthorized attacker to elevate privileges over a network"` — MSRC
CVE-2026-139934, CWE-863, CVSS 9.8, KEV 2026-12-04), so the surface had to be derived from the
vendor's own operational documentation, the same way `lab/acronis-87887` derives its routes from the
vendor's package.

| file | what it does |
|---|---|
| `Containerfile` | one image, one build arg `ARM=vuln\|patched`; the only difference between the two victims is whether the front door asks for the caller's credential |
| `build-vhost.py` | renders `tmp/conf.d/{vuln,patched}.conf` **out of `controller/signatures/signatures.yaml`** — 48 `location =` blocks, one per declared path spelling, each with its body; `--check` fails if the tree and the store disagree |
| `provision.sh` | regenerates the configs, builds both arms, runs both containers (locally or through `ssh` + `sudo -n podman` on ff-apache02), then probes each arm |
| `poc.py` | the harness: probes every path the store declares, with the HTTP method that variant declares, and prints the answer matrix + the `EXPLOITED` / `NOT-VULNERABLE` verdict |
| `gw-ab.py` | the two-arm gateway A/B (`--only CVE-2026-139934` vs `--exclude CVE-2026-139934`), ported from `lab/acronis-87887/gw-ab.py` |
| `tmp/` | gitignored build context (the rendered configs), produced by `provision.sh` |

The app runbook is `lab/apps/apim.md`; the ledger entry is
`lab/exploits/CVE-2026-139934/manifest.json`; the run artefacts are
`data/lab/poc-runs/CVE-2026-139934-20261204T232106Z` and
`data/lab/sessions/cve-2026-139934-deploy-20261204T232731Z`.

## Why an authored victim, and what the published container could not do

`mcr.microsoft.com/azure-api-management/gateway` (the *self-hosted gateway* runtime) was pulled and
run here on 2026-12-04. Unconfigured it answers `200` with **zero bytes** for every path — including
the ARM-style management URLs — and logs:

```
No valid authentication was configured for the configuration API. The supported authentication
model(s) are through gateway tokens, Azure AD application or managed identity.
```

That runtime is the data-plane gateway, not the Classic management surface this CVE is about, and
it cannot be given a configuration without an actual APIM resource to fetch it from. A victim that
answers 200-with-no-body for everything cannot demonstrate *a secret being disclosed*, which is the
half of the proof the ledger requires (`proof.effect_observed`). So the victim serves documented
bodies instead, and the difference between the two arms is the thing the CVE says changed.

## Where the 48 path spellings come from

The entry declares three variants; each path is stored twice, once in ARM's spelling and once in the
gateway's lowercase fold, because the gateway matches case-sensitively on the prefix while Azure's
own URLs are case-mixed (`resourceGroups`, `Microsoft.ApiManagement`, `listSecrets`) and tooling
(`az rest`, the Azure CLI's generated URLs, the C# SDK) emits both. 24 paths × 2 spellings = 48.

| variant | tier | operations (the path after `…/Microsoft.ApiManagement/service/ff-lab-apim`) | what the vhost answers |
|---|---|---|---|
| `arm_secrets_operations` | 1 | `tenant/access/listSecrets`, `subscriptions/{guid}/listSecrets`, `authorizationServers/aad-b2c/listSecrets`, `openidConnectProviders/azuread/listSecrets`, `identityProviders/AzureActiveDirectory/listSecrets`, `gateways/default/listKeys` | the `SecretCollection`/`accessSecret`/`gatewayKeys` contracts the 2024-05-01 reference documents for each — with the lab's own credential values in them, so `poc.py` can quote what leaked |
| `arm_key_regeneration` | 1 | `tenant/access/regeneratePrimaryKey`, `tenant/access/regenerateSecondaryKey`, `subscriptions/{guid}/regeneratePrimaryKey`, `subscriptions/{guid}/regenerateSecondaryKey`, `namedValues/ff-lab-backend-key/refreshSecret` | `204 No Content` for the four `regenerate*` operations (that is the documented answer, and the only shape the reference gives), and the `NamedValueContract` for `refreshSecret` |
| `arm_credential_collection_reads` | 2 | `subscriptions`, `apis`, `backends`, `authorizationServers`, `openidConnectProviders`, `identityProviders`, `authorizationProviders`, `loggers`, `namedValues`, `products`, `gateways`, `policies/policy`, `apis/echo-api/policies/policy` | the list contracts (`{"value":[…],"count":n}`) and, for the two policy routes, the raw XML document the reference returns for `?format=rawxml` |

The URLs themselves are the ones Microsoft's remediation guide prints — *"Rotating credentials in
Azure API Management"* (Tech Community, 2026-11-21, updated 2026-11-22), whose every step is
`az rest --method post --url "{base}/tenant/access/listSecrets?api-version=2024-05-01"`-shaped —
instantiated with the lab's ARM identity (`subscriptions/a1b2c3d4-…`, `resourceGroups/rg-fleet-prod`,
`service/ff-lab-apim`). The response bodies are the ones the [APIM REST reference][ref] /
[2024-05-01 spec][spec] documents for those operations, filled with lab values. The guide is the
reason a URI signature is derivable at all; the reference is the reason the bodies are not invented.

[ref]: https://learn.microsoft.com/en-us/rest/api/apimanagement/
[spec]: https://github.com/Azure/azure-rest-api-specs/tree/main/specification/apimanagement/resource-manager/Microsoft.ApiManagement/ApiManagement/stable/2024-05-01

## The two arms, and the one thing that differs

`build-vhost.py` writes `tmp/conf.d/vuln.conf` and `tmp/conf.d/patched.conf`; the Containerfile
copies the chosen one to `/etc/nginx/nginx.conf`. Both files declare the same 48 `location =` blocks
and the same `error_page 404 = @arm_error` body (ARM's `ErrorResponse` envelope,
`{"error":{"code":"InvalidResourceType",…}}`), which is what makes the entry's *negative* fixtures
answerable instead of nginx-default. The patched arm adds, on every location:

```nginx
if ($http_authorization = "") { return 401 '{"error":{"code":"InvalidAuthenticationToken", …'; }
```

with `WWW-Authenticate: Bearer authorization_uri="https://login.microsoftonline.com/…",
resource="https://management.azure.com/"` — the challenge ARM itself sends. Measured, both arms and
the with-token control, in `check-vuln.txt` / `check-patched.txt` next door.

Two details that are easy to get wrong and are encoded in the generator:

* **`nginx -t` and the count are baked into the image** (`RUN … test "$(grep -c 'location = ' …)"
  -eq 48`), so a hand-edited config copied into the build context fails the build rather than
  silently shipping a route set that differs from the entry.
* **the `if` is per-location, not server-level**: an `if` at server level in nginx changes which
  `location` wins for the request, which is how a "401 from the patched twin" can end up being a 404
  from the wrong block. The generator emits the same block in all 48 locations.

## Re-running it

```bash
lab/apim-139934/provision.sh                     # regenerate, build both arms, run both containers
./lab/apim-139934/poc.py exploit --target http://10.20.0.226:8120 --arm vuln
./lab/apim-139934/poc.py exploit --target http://10.20.0.226:8121 --arm patched
./lab/apim-139934/gw-ab.py --repo . --run data/lab/poc-runs/<new-run> \
    --backend http://10.20.0.226:8120 --port-with 8820 --port-without 8821
```

`data/lab/poc-runs/CVE-2026-139934-20261204T232106Z/run-lab.sh` is that sequence as executed, and
the same directory holds everything those commands produced (the two matrices, both verdicts,
`arms.json`, both arm policies, both gateway logs, `with/bodies/`, `with/spool/`).
