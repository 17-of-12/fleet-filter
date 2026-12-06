#!/usr/bin/env python3
r"""Render the CVE-2026-139934 victim's nginx configuration from the signature store.

    ./build-vhost.py                     # -> tmp/conf.d/{vuln,patched}.conf
    ./build-vhost.py --check             # exit 1 if the rendered files are stale

Why the vhost is generated and not written by hand
--------------------------------------------------
`controller/signatures/signatures.yaml` declares 48 path spellings for this CVE - each operation's
ARM spelling plus the lowercase form the gateway actually compares against (the entry's "Case
spelling" paragraph). A hand-written vhost would be a second copy of that list, and a second copy of
a path list is the bug class the store exists to prevent: CVE-2026-120705's PR #63 review found a
store entry whose claim covered 64 path combinations while the deployed prefix set matched 2 of
them. So the store is the input here, and this file only decides *what the service would have said*
for each declared path.

What each path answers, and where that comes from
-------------------------------------------------
Every body is the response the APIM REST reference documents for that exact operation - the same
reference the guide's `az rest --url` examples point at - filled with the lab's own credential
values (see `README.md` for the page fetched per operation and the sample response copied from it).
Two conventions are worth stating because they are the difference between a victim and a stub:

  * The four `regenerate*` operations answer `204 No Content` with no body at all, because 204 is
    what the reference documents and what the guide's own PowerShell asserts
    (`if ([int]$response.StatusCode -ne 204) { throw ... }`).
  * `namedValues/{nv}/refreshSecret` answers `200` with the `NamedValueContract`, and the contract
    for a Key Vault-sourced named value carries no plaintext value - only `keyVault.secretIdentifier`
    - which is the honest shape for the guide's Key Vault refresh (it is documented 200/202, not 204).

The two arms differ by exactly one thing, the caller's credential (see lab/apps/apim.md):

  vuln.conf     answers every declared path whether or not the request carries `Authorization:` -
                the pre-fix state the CVE describes, where the request is executed without the
                caller being authorised.
  patched.conf  the same locations, each one first requiring an `Authorization:` value; without it
                the answer is `401` with ARM's error envelope and
                `WWW-Authenticate: Bearer authorizationUri="https://login.microsoftonline.com/..."`
                - ARM's `azure_auth` (oauth2 implicit) expressed at the front door. With any bearer
                value the path answers exactly what the vuln arm answers, which is what makes the 401
                a verdict on the request rather than the application being down.

There is no docroot on purpose: `return 200 '<body>'` keeps one copy of each response body. An
`htdocs/` tree plus `try_files` would put the same 48 bodies in two files that can disagree, which is
the failure mode this script exists to remove.
"""

import argparse
import hashlib
import os
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required (use <repository>/.venv/bin/python)")

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STORE = os.path.join(REPO_ROOT, "controller", "signatures", "signatures.yaml")
CVE = "CVE-2026-139934"

# The lab's ARM resource identity, the same values the store's literals instantiate.
SUB = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
RG = "rg-fleet-prod"
SVC = "ff-lab-apim"
BASE_CANON = "/subscriptions/%s/resourceGroups/%s/providers/Microsoft.ApiManagement/service/%s" % (SUB, RG, SVC)
BASE_FOLD = BASE_CANON.lower()

JSON = "application/json"
XML = "application/xml"
AV = "api-version=2024-05-01"
RAV = "format=rawxml&api-version=2024-05-01"

# (variant, path-after-base) -> (content_type, status, body). `None` content type and body means
# `204 No Content`. Both spellings of every path are registered (see `keys_for`), because the store
# declares both and the vhost answers both.
SECRETS = {
    "tenant/access/listSecrets": (JSON, 200,
                                  '{"id":"5f3e2d1c0b9a87654321fe01",'
                                  '"primaryKey":"ff-lab-apim-legacy-access-primary-8f2c4d9e1a7b3c5d",'
                                  '"secondaryKey":"ff-lab-apim-legacy-access-secondary-6e5f4a3b2c1d0e9f",'
                                  '"enabled":true}'),
    "subscriptions/5f4a3b2c-1d0e-4b9a-8c7d-6e5f4a3b2c1d/listSecrets": (JSON, 200,
                                                                        '{"primaryKey":"ff-lab-apim-sub-primary-1a2b3c4d5e6f7a8b",'
                                                                        '"secondaryKey":"ff-lab-apim-sub-secondary-9f8e7d6c5b4a3f2e"}'),
    "authorizationServers/aad-b2c/listSecrets": (JSON, 200,
                                                 '{"clientSecret":"ff-lab-oauth-client-secret-4c3b2a1908f7e6d5",'
                                                 '"resourceOwnerUsername":"ff-lab-ro-user",'
                                                 '"resourceOwnerPassword":"ff-lab-ro-password-2b1a0f9e8d7c"}'),
    "openidConnectProviders/azuread/listSecrets": (JSON, 200,
                                                   '{"clientSecret":"ff-lab-oidc-client-secret-b6a5948372c1d0e1"}'),
    "identityProviders/AzureActiveDirectory/listSecrets": (JSON, 200,
                                                           '{"clientSecret":"ff-lab-aad-client-secret-7a6b5c4d3e2f1a0b"}'),
    "gateways/default/listKeys": (JSON, 200,
                                  '{"primary":"ff-lab-gateway-primary-key-3c2b1a0f9e8d7c6b",'
                                  '"secondary":"ff-lab-gateway-secondary-key-0f1e2d3c4b5a6978"}'),
}

# The rotation operations: four 204s and the one operation the reference answers with a body.
ROTATION = {
    "tenant/access/regeneratePrimaryKey": (None, 204, None),
    "tenant/access/regenerateSecondaryKey": (None, 204, None),
    "subscriptions/5f4a3b2c-1d0e-4b9a-8c7d-6e5f4a3b2c1d/regeneratePrimaryKey": (None, 204, None),
    "subscriptions/5f4a3b2c-1d0e-4b9a-8c7d-6e5f4a3b2c1d/regenerateSecondaryKey": (None, 204, None),
    "namedValues/ff-lab-backend-key/refreshSecret": (JSON, 200,
                                                      '{"id":"%s/namedValues/ff-lab-backend-key",'
                                                      '"name":"ff-lab-backend-key",'
                                                      '"type":"Microsoft.ApiManagement/service/namedValues",'
                                                      '"properties":{"displayName":"ff-lab-backend-key",'
                                                      '"valueSource":"KeyVault","keyVault":'
                                                      '{"secretIdentifier":"https://ff-lab-kv.vault.'
                                                      'azure.cn/secrets/apim-backend/'
                                                      '8c1f4a2b6d3e4c5f9a0b1c2d3e4f5a6b"},'
                                                      '"secret":true}}' % BASE_CANON),
}

# The inventory reads (variant `arm_credential_collection_reads`): the list contracts the guide runs
# before rotating anything.
COLLECTIONS = {
    "subscriptions": (JSON, '{"value":[{"id":"%s/subscriptions/5f4a3b2c-1d0e-4b9a-8c7d-'
                            '6e5f4a3b2c1d","name":"5f4a3b2c-1d0e-4b9a-8c7d-6e5f4a3b2c1d",'
                            '"type":"Microsoft.ApiManagement/service/subscriptions","properties":'
                            '{"scope":"%s/apis/echo-api","state":"active","allowTracing":true,'
                            '"notifyAccountOperator":"NotYet"}}],"count":1}' % (BASE_CANON, BASE_CANON)),
    "apis": (JSON, '{"value":[{"id":"%s/apis/echo-api","name":"echo-api","type":'
                   '"Microsoft.ApiManagement/service/apis","properties":{"displayName":"Echo API",'
                   '"path":"echo-api","protocols":["https"],"serviceUrl":"https://api.lab.internal'
                   '/v1","apiRevision":"1"}}],"count":1}' % BASE_CANON),
    "backends": (JSON, '{"value":[{"id":"%s/backends/echo-backend","name":"echo-backend","type":'
                       '"Microsoft.ApiManagement/service/backends","properties":{"title":"Echo API '
                       'backend","description":"The single backend of the lab instance",'
                       '"resourceId":"https://api.lab.internal","protocol":{"proxy":'
                       '{"authenticationType":"Anonymous"}}}}],"count":1}' % BASE_CANON),
    "authorizationServers": (JSON, '{"value":[{"id":"%s/authorizationServers/aad-b2c","name":'
                                   '"aad-b2c","type":"Microsoft.ApiManagement/service/'
                                   'authorizationServers","properties":{"displayName":"Azure AD B2C",'
                                   '"authorizationEndpoint":"https://login.microsoftonline.com/tfp/'
                                   'oauth2/v2.0/authorize","tokenEndpoint":"https://login.'
                                   'microsoftonline.com/tfp/oauth2/v2.0/token","grantTypes":'
                                   '["authorizationCode"],"clientRegistrationEndpoint":"https://portal'
                                   '.azure.com","clientSecret":"*** are hidden in the list '
                                   'contract"}}],"count":1}' % BASE_CANON),
    "openidConnectProviders": (JSON, '{"value":[{"id":"%s/openidConnectProviders/azuread","name":'
                                     '"azuread","type":"Microsoft.ApiManagement/service/'
                                     'openidConnectProviders","properties":{"displayName":"Azure AD",'
                                     '"audience":"ff-lab-apim-api","openidConnectAuthority":"https://'
                                     'login.microsoftonline.com/","serviceEndpoint":"https://login.'
                                     'microsoftonline.com/common/v2.0","additionalClaimNames":'
                                     '["name"],"description":"the lab instance"}}],"count":1}'
                               % BASE_CANON),
    "identityProviders": (JSON, '{"value":[{"id":"%s/identityProviders/AzureActiveDirectory","name":'
                                '"AzureActiveDirectory","type":"Microsoft.ApiManagement/service/'
                                'identityProviders","properties":{"clientId":"ff-lab-aad-client-id",'
                                '"clientType":"Public","audience":"ff-lab-apim-api","redirectUrl":'
                                '"https://management.azure.com","description":"the lab instance"}}],'
                              '"count":1}' % BASE_CANON),
    "authorizationProviders": (JSON, '{"value":[{"id":"%s/authorizationProviders/ClientCertificate"'
                                     ',"name":"ClientCertificate","type":"Microsoft.ApiManagement/'
                                     'service/authorizationProviders","properties":{"title":"Client '
                                     'certificate authorization","description":"the lab instance",'
                                     '"clientCertificateIds":[]}}],"count":1}' % BASE_CANON),
    "loggers": (JSON, '{"value":[{"id":"%s/loggers/azuremonitor","name":"azuremonitor","type":'
                       '"Microsoft.ApiManagement/service/loggers","description":"the lab instance",'
                       '"properties":{"loggerType":"azureEventCollector","resourceId":'
                       '"/subscriptions/%s","credentials":{"accessToken":'
                       '"*** hidden in the list contract"}}}],"count":1}' % (BASE_CANON, SUB)),
    "namedValues": (JSON, '{"value":[{"id":"%s/namedValues/ff-lab-backend-key","name":'
                           '"ff-lab-backend-key","type":"Microsoft.ApiManagement/service/namedValues",'
                           '"properties":{"displayName":"ff-lab-backend-key","valueSource":'
                           '"KeyVault","secret":true}}],"count":1}' % BASE_CANON),
    "products": (JSON, '{"value":[{"id":"%s/products/starter","name":"starter","type":'
                        '"Microsoft.ApiManagement/service/products","properties":{"displayName":'
                        '"Starter","state":"published","description":"the lab instance","terms":[]}}],'
                      '"count":1}' % BASE_CANON),
    "gateways": (JSON, '{"value":[{"id":"%s/gateways/default","name":"default","type":'
                        '"Microsoft.ApiManagement/service/gateways","properties":{"name":'
                        '"ff-lab-apim","location":"westeurope","description":"the regional gateway",'
                        '"vpnTypes":[]}}],"count":1}' % BASE_CANON),
    "policies/policy": (XML, '<?xml version="1.0" encoding="utf-8"?>\n'
                             '<!-- IMPORTANT:\n     - Policy elements can appear only within the '
                             '<inbound>, <outbound>, <backend> section elements.\n     - Save this '
                             'document to set the gateway configuration.\n-->\n<policies>\n  '
                             '<inbound>\n    <base />\n  </inbound>\n  <backend>\n    <base />\n  '
                             '</backend>\n  <outbound>\n    <base />\n  </outbound>\n  <on-error>\n'
                             '    <base />\n  </on-error>\n</policies>\n'),
    "apis/echo-api/policies/policy": (XML, '<?xml version="1.0" encoding="utf-8"?>\n'
                                           '<!-- IMPORTANT:\n     - Policy elements can appear only '
                                           'within the <inbound>, <outbound>, <backend> section '
                                           'elements.\n-->\n<policies>\n  <inbound>\n    <base />\n'
                                           '    <forward-request timeout-in-seconds="30" />\n  '
                                           '</inbound>\n  <outbound>\n    <base />\n  </outbound>\n'
                                           '</policies>\n'),
}

def index(table):
    """Normalise a table to 3-tuples and register each answer under both path spellings.

    The store declares `/resourceGroups/.../tenant/access/listSecrets` and its lowercase twin; the
    lowercase form carries no case information, so both keys have to be registered here rather than
    derived from the path being asked about.
    """
    out = {}
    for key, value in table.items():
        answer = value if len(value) == 3 else (value[0], 200, value[1])
        out[key] = answer
        out[key.lower()] = answer
    return out


TABLES = {
    "arm_secrets_operations": index(SECRETS),
    "arm_key_regeneration": index(ROTATION),
    "arm_credential_collection_reads": index(COLLECTIONS),
}

# ARM's error envelope for a request the front door refuses (`ErrorResponse` contract shape; the
# wording is the one management.azure.com returns when no token was sent, and the lab's own copy of
# that sentence is the reason `az apim` prints when it is not logged in).
ARM_UNAUTHORISED = ('{"error":{"code":"InvalidAuthenticationToken","message":"The authorization '
                    'header is missing. The supported authentication model(s) are through gateway '
                    'tokens, Azure AD application or managed identity.","target":"Authorization",'
                    '"details":[]}}')


def quote(text):
    """An nginx single-quoted string. Bodies contain no apostrophe; this checks instead of hoping."""
    if "'" in text:
        raise SystemExit("a response body contains an apostrophe, which nginx cannot quote: %r"
                         % text[:60])
    return "'%s'" % text


def store_variants(path=STORE, cve=CVE):
    """[(variant_name, [prefix, ...]), ...] read from the store, both spellings per operation."""
    with open(path) as handle:
        store = yaml.safe_load(handle)
    for entry in store.get("signatures", []) or []:
        if entry.get("id") != cve:
            continue
        variants = [(v["name"], list(v.get("gateway_prefixes", []) or []))
                    for v in entry.get("variants", []) or []]
        if not variants:
            sys.exit("%s has no variants in %s" % (cve, path))
        return variants
    sys.exit("%s is not in %s" % (cve, path))


def after_base(path):
    """The path after the ARM base, in whichever spelling `path` uses."""
    for base in (BASE_CANON, BASE_FOLD):
        if path.startswith(base + "/"):
            return path[len(base) + 1:]
    raise SystemExit("%s is not under the lab ARM base %s" % (path, BASE_CANON))


def answer_for(variant, path):
    """(content_type, status, body) for one declared prefix; KeyError means the store moved ahead."""
    table = TABLES.get(variant)
    if table is None:
        raise SystemExit("variant %s is not known to this builder" % variant)
    relative = after_base(path)
    if relative in table:
        return table[relative]
    raise SystemExit("%s: no response defined for %s (%s) - the store declares a path this "
                     "builder does not answer, so the two have drifted" % (path, variant, relative))


def render(arm, variants):
    """One nginx configuration per arm; the only difference is whether a location demands a token."""
    if arm not in ("vuln", "patched"):
        raise SystemExit("arm must be vuln or patched, not %s" % arm)
    lines = ["user  nginx;",
             "worker_processes  1;",
             "error_log  /var/log/nginx/error.log  warn;",
             "pid        /var/run/nginx.pid;",
             "events { worker_connections  64; }",
             "http {",
             "    include       /etc/nginx/mime.types;",
             "    default_type  application/octet-stream;",
             "    access_log  /var/log/nginx/access.log;",
             "",
             "# CVE-2026-139934 victim, arm %r." % arm,
             "# Generated by lab/apim-139934/build-vhost.py from controller/signatures/signatures.yaml;",
             "# every `location` below is a path that entry declares and nothing else. Do not edit by",
             "# hand: the generator's --check compares this file with the store and fails on drift.",
             "",
             "    # $ff_authorised is 0 exactly when the request carries no `Authorization:` value.",
             "    # The vuln arm never reads it. Every location in patched.conf does, and that read is",
             "    # the whole difference between the two victims (see lab/apps/apim.md).",
             "    map $http_authorization $ff_authorised {",
             "        default  1;",
             '        ""       0;',
             "    }",
             "",
             "    server {",
             "        listen       80;",
             "        server_name  %s localhost 127.0.0.1;" % SVC]
    if arm == "patched":
        lines += ["",
                  "        # ARM authenticates with `azure_auth` (oauth2 implicit,",
                  "        # https://login.microsoftonline.com/common/oauth2/authorize, scope",
                  "        # user_impersonation) - the same contract the APIM REST reference prints under",
                  "        # every operation in this set. The lab checks that a bearer value is present",
                  "        # rather than validating one: the CVE's claim is that the pre-fix service",
                  "        # checked nothing at all, so the fix arm has to differ in exactly this.",
                  "        error_page 401 = @ff_arm_unauthorised;"]
    lines.append("")
    for variant, prefixes in variants:
        lines.append("        # ---- variant %s: %d declared path spellings" % (variant, len(prefixes)))
        for path in prefixes:
            content_type, status, body = answer_for(variant, path)
            lines.append('        location = "%s" {' % path)
            if arm == "patched":
                lines.append("            if ($ff_authorised = 0) {")
                lines.append("                return 401;")
                lines.append("            }")
            if status == 204:
                lines.append("            return 204;")
            else:
                lines.append("            default_type %s;" % content_type)
                lines.append("            add_header Cache-Control 'no-store' always;")
                lines.append("            return 200 %s;" % quote(body))
            lines.append("        }")
    lines.append("")
    lines.append("        # Every path the store does not declare. The body is ARM's own error envelope")
    lines.append("        # rather than nginx's HTML 404 page, because the A/B's negative fixtures must")
    lines.append("        # show what the origin answers - an nginx-styled 404 on an ARM path would be")
    lines.append("        # indistinguishable from the gateway's own answer in the with-arm.")
    lines.append("        location / {")
    if arm == "patched":
        lines += ["            if ($ff_authorised = 0) {", "                return 401;", "            }"]
    lines.append("            default_type application/json;")
    lines.append("            add_header Cache-Control 'no-store' always;")
    lines.append("            return 404 %s;" % quote('{"error":{"code":"InvalidResourceType",'
                                                      '"message":"The requested resource %s does not '
                                                      'belong to the API Management service %s, or it '
                                                      'does not exist.","details":[]}}'
                                                      % ("{0}", SVC)))
    lines.append("        }")
    if arm == "patched":
        lines += ["",
                  "        # The 401 the fixed front door returns: ARM's envelope plus the header that",
                  # A named location is used so the header appears only on the 401, which is the only
                  # place HTTP wants it (nginx's `add_header` inside the answered location would also
                  # attach it to the 200s).
                  "        # tells the client how to authenticate.",
                  "        location @ff_arm_unauthorised {",
                  "            default_type application/json;",
                  "            add_header WWW-Authenticate 'Bearer "
                  "authorizationUri=\"https://login.microsoftonline.com/common/oauth2/authorize\", "
                  "error=\"invalid_token\", error_description=\"The authorization header is "
                  "missing\"' always;",
                  "            add_header Cache-Control 'no-store' always;",
                  "            return 401 %s;" % quote(ARM_UNAUTHORISED),
                  "        }"]
    lines.append("    }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Render the CVE-2026-139934 victim vhost from the store")
    parser.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                      "tmp", "conf.d"))
    parser.add_argument("--check", action="store_true",
                        help="compare what is on disk with what the store renders; exit 1 on drift")
    args = parser.parse_args(argv)

    variants = store_variants()
    for arm in ("vuln", "patched"):
        text = render(arm, variants)
        path = os.path.join(args.out, "%s.conf" % arm)
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if args.check:
            if not os.path.exists(path):
                sys.exit("%s is missing (run ./build-vhost.py)" % path)
            with open(path) as handle:
                current = handle.read()
            if current != text:
                sys.exit("%s is stale: sha256 %s on disk, %s from the current store"
                         % (path, hashlib.sha256(current.encode("utf-8")).hexdigest()[:12], digest[:12]))
            print("%s matches the store (sha256 %s)" % (path, digest[:12]))
            continue
        os.makedirs(args.out, exist_ok=True)
        with open(path, "w") as handle:
            handle.write(text)
        print("wrote %s (%d bytes, sha256 %s)" % (path, len(text), digest[:12]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
