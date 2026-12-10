#!/usr/bin/env python3
r"""The one place the lab's SAML signing rule is written, and the generator it implies.

    ./sign.py                 # show what the rule gives and whether the tree matches it
    ./sign.py --write         # (re)generate saml/response_signed.xml, response_forged.xml
    ./sign.py --check         # exit 1 if the derived documents are stale (provision.sh runs it)
    ./sign.py --digest FILE   # the signature this rule gives for a response or a bare assertion

Why this file exists
--------------------
`CVE-2026-0342` is "improper signature validation": the entire difference between the lab's two
arms is one comparison, `SignatureValue == the value the IdP key produces over the assertion`. The
lab has no PAN-OS binary and stdlib Python has no XML-DSig, so the check has to be a rule the lab
*states* rather than an algorithm it *runs* - and a rule stated twice drifts. It had already been
stated twice: `saml/response_signed.xml` carried `iGPwdb9cjPCbkbQoLVQqiM6A6gBs8jIX26Cp9wFkMwk=`,
which nothing in this repo reproduces (it survived from an earlier revision of
`response_signed.template.xml`; SHA-256 and HMAC-SHA256 over the assertion, the template, and the
base64 forms all give different values), while `app/panos.py` and `gen_store_entry.py` each needed
the recipe. So the rule lives here and everybody else asks it: the app reads the key out of the
generated arm file, and the arm file is generated from here.

The rule
--------
    signature(assertion_bytes) = base64( SHA-256( IDP_KEY || assertion_bytes ) )
    IDP_KEY                    = b"panos-0342-idp-key-v1\x00"

A keyed SHA-256 where the product uses RSA-SHA256. It is *keyed*, so a value an attacker cannot
recompute without the IdP secret still fails the check - the property CVE-2026-0342 removes - but it
is not asymmetric crypto and nothing in this lane may claim it is. The template's
`ds:SignatureMethod` still names `rsa-sha256`, so the document records what a real IdP would have
used while the lab's check stays something the victim can actually compute.

The signature covers the `<saml:Assertion>` element's bytes - that is what XML-DSig signs, the
`<samlp:Response>` only carries it - so `signature()` is handed exactly that element, and
`--digest` accepts either a response or a bare assertion and picks the assertion out of it.
"""
import base64
import hashlib
import os
import re
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
TEMPLATE = os.path.join(HERE, "response_signed.template.xml")
PLACEHOLDER = "SIGNATURE_PLACEHOLDER"
IDP_KEY = b"panos-0342-idp-key-v1\x00"

# The wrong signature, written as base64 of the ASCII "forged-noway" so it reads as a wrong value at
# a glance and cannot be confused with a typo. `response_forged.xml` is the same document with this
# in `<ds:SignatureValue>`: the exploit's request, exactly - a real assertion the attacker cannot
# sign, in a response the vulnerable build accepts anyway.
FORGED_SIGNATURE = base64.b64encode(b"forged-noway").decode("ascii")

ASSERTION_RE = re.compile(rb"<saml:Assertion\b.*?</saml:Assertion>", re.S)
SIGNATURE_RE = re.compile(r"<ds:SignatureValue>([^<]*)</ds:SignatureValue>")

DOCUMENTS = {
    # output filename -> how its <ds:SignatureValue> is filled from the template
    "response_signed.xml": "sign",     # a real sign-in: the check passes on both arms
    "response_forged.xml": "forge",    # the exploit's request: 200 on vuln, 401 on patched
}


def assertion_of(xml):
    """The bytes of the `<saml:Assertion>` element inside a response, or None if it has none."""
    data = xml if isinstance(xml, bytes) else xml.encode("utf-8")
    match = ASSERTION_RE.search(data)
    return match.group(0) if match else None


def signature_for(assertion_bytes):
    """The value IDP_KEY produces over the assertion element's bytes."""
    return base64.b64encode(hashlib.sha256(IDP_KEY + assertion_bytes).digest()).decode("ascii")


def signature(xml):
    """The value IDP_KEY produces over the assertion inside `xml` (a response or a bare assertion)."""
    assertion = assertion_of(xml)
    if assertion is None:
        raise ValueError("no <saml:Assertion> element in %d bytes of input" % len(
            xml if isinstance(xml, bytes) else xml.encode("utf-8")))
    return signature_for(assertion)


def verifies(xml):
    """Does the `<ds:SignatureValue>` `xml` carries equal the value the IdP key produces?

    The one question CVE-2026-0342 is about, answered the way the patched build answers it: a
    response with no assertion, or with no SignatureValue, does not verify. The vulnerable build
    never calls this, which is the whole bug - so `app/panos.py` calls it only when
    `verify_signature` is true.
    """
    assertion = assertion_of(xml)
    if assertion is None:
        return False
    return signature_for(assertion) == signature_in(xml)
def response_xml(body):
    """The SAML response XML a request carries, from a form body or a query string; None if none.

    One parser for three parties - `lab/panos-0342/build-vhost.py` (which predicts the answer),
    `lab/panos-0342/app/panos.py` (which gives it) and `poc.py` (which records it) - because two
    parsers is how CVE-2026-115560 ended up signing a request the exploit never sends. It understands
    the two spellings the store declares as fixtures: `SAMLResponse=<base64>` (what a browser posts -
    the HTTP-POST binding base64-encodes the response and then URL-encodes that) and
    `SAMLResponse=<raw xml>` (what `curl -d` posts).
    """
    if body is None:
        return None
    for part in str(body).split("&"):
        if not part.startswith("SAMLResponse="):
            continue
        value = part[len("SAMLResponse="):]
        if not value:
            continue
        # Every spelling the store declares, in the order a real SP would produce them: the XML as the
        # IdP wrote it, that base64-encoded, and that base64 then percent-encoded (what the HTTP-POST
        # binding puts in the form field). Trying only the first two is what made the
        # `forged_encoded` fixture answer the login page on both arms.
        for candidate in (value, urllib.parse.unquote(value)):
            if "<saml" in candidate or "<SAML" in candidate:
                return candidate
            try:
                decoded = base64.b64decode(candidate, validate=True).decode("utf-8", "replace")
            except Exception:  # noqa: BLE001 - a value that is not base64 is simply not a SAML response
                continue
            if "<saml" in decoded or "<SAML" in decoded:
                return decoded
    return None


def signature_in(xml):
    """The `<ds:SignatureValue>` a response carries - what an SP reads - or '' when it has none.

    An empty string is the honest answer for `saml/response_unsigned.xml`: a response with no
    Signature element carries no value, so it can never equal the value the key produces, which is
    why the patched arm rejects it and the vulnerable one happily authenticates it.
    """
    text = xml if isinstance(xml, str) else xml.decode("utf-8", "replace")
    match = SIGNATURE_RE.search(text)
    return match.group(1) if match else ""


def render(document):
    """The document's bytes: the template with its SignatureValue filled per DOCUMENTS[document]."""
    with open(TEMPLATE) as handle:
        text = handle.read()
    if PLACEHOLDER not in text:
        raise SystemExit("%s has no %s" % (TEMPLATE, PLACEHOLDER))
    if DOCUMENTS[document] == "sign":
        value = signature(text.replace(PLACEHOLDER, "x"))
    elif DOCUMENTS[document] == "forge":
        value = FORGED_SIGNATURE
    else:  # pragma: no cover
        raise SystemExit("unknown fill mode %r for %s" % (DOCUMENTS[document], document))
    return text.replace(PLACEHOLDER, value).rstrip("\n") + "\n"


def main(argv):
    if "--digest" in argv:
        path = argv[argv.index("--digest") + 1]
        print("%s  %s" % (path, signature(open(path, "rb").read())))
        return 0

    bad = 0
    for name, mode in DOCUMENTS.items():
        path = os.path.join(HERE, name)
        want = render(name)
        have = open(path).read() if os.path.exists(path) else None
        state = "ok" if have == want else ("missing" if have is None else "STALE")
        detail = "" if state == "ok" else "  (expected %r)" % want[:96]
        if state != "ok":
            bad += 1
        print("%-22s %-7s mode=%s signature=%s%s"
              % (name, state, mode,
                 (have or want).split("<ds:SignatureValue>")[1].split("<")[0], detail))

    if "--write" in argv:
        for name in DOCUMENTS:
            with open(os.path.join(HERE, name), "w") as handle:
                handle.write(render(name))
        print("wrote %s" % ", ".join(sorted(DOCUMENTS)))
        return 0
    if "--check" in argv and bad:
        return 1
    if bad:
        print("\n%d document(s) out of date - run ./sign.py --write" % bad)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
