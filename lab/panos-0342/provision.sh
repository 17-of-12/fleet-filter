#!/usr/bin/env bash
# Build and start both CVE-2026-0342 victims, then print the answers that are the claim.
#
#   ff-panos-0342-vuln     :8128  PAN-OS 11.2.16-h3  - a forged SAML response is answered
#                                                       `200 auth-status=authenticated@total=612`
#   ff-panos-0342-patched  :8129  PAN-OS 11.2.16-h4  - the same bytes are answered
#                                                       `400 SAMLResponse is invalid`, and the signed
#                                                       assertion is still accepted
#
# One Containerfile and one build arg, so the twins differ by the SAML decision and the advertised
# version and nothing else (lab/apps/php.md: the control arm is required evidence, not an optional
# extra). Both arm specs come from controller/signatures/signatures.yaml through build-vhost.py,
# never copied by hand, and `build-vhost.py --check` runs here so a stale committed spec fails the
# provision instead of silently producing an A/B that measured a different appliance - the rule
# lab/dotnet-142748/provision.sh states, applied to a victim that is a Python app rather than a vhost.
#
# Usage:
#   ./provision.sh                        # regenerate, build both arms, run both containers on ff-apache02
#   ./provision.sh --build-only           # build the images, do not (re)start the containers
#   SSH= RUNTIME=docker ./provision.sh    # build and run on the machine you are on
#   VULN_PORT=18128 PATCHED_PORT=18129 SSH= RUNTIME=none ./provision.sh   # serve from this checkout
#
# The default host is ff-apache02 (10.20.0.226), the victim host lab/manifest.json allocates ports
# from; 8128/8129 are this CVE's pair (8124/8125 are CVE-2026-142748, 8126/8127 CVE-2026-136716).
# `SSH= RUNTIME=none` runs the app straight out of this checkout instead of building images - the same
# panos.py the images COPY, which is how the pair was first exercised before the Containerfile existed.
set -euo pipefail
cd "$(dirname "$0")"

VULN_PORT=${VULN_PORT:-8128}
PATCHED_PORT=${PATCHED_PORT:-8129}
# The image tag is the product version the container advertises, so the pair reads
# `localhost/ff-panos-0342:11.2.16-h3` (vuln) and `:11.2.16-h4` (patched) - the same reading
# lab/manifest.json carries for kartoza/geoserver:2.28.5 vs 2.28.6, and the reason lab/exploits/
# CVE-2026-0342/manifest.json's `victims[].version` are those two strings and not a lab-internal 1.0.0.
TAG_VULN=${TAG_VULN:-11.2.16-h3}
TAG_PATCHED=${TAG_PATCHED:-11.2.16-h4}
SSH=${SSH-operator@10.20.0.226}
SSH_KEY=${SSH_KEY:-~/.ssh/fleet_dispatch_key}
RUNTIME=${RUNTIME:-podman}
STAGE=${STAGE:-$PWD/tmp/stage}
BUILD_ONLY=${1:-}
[ -n "${PYTHON:-}" ] || PYTHON=python3
if [ -x <repository>/.venv/bin/python ]; then
    PYTHON=<repository>/.venv/bin/python   # has PyYAML; bare python3 may not
fi

# Where the probes in step 4 are aimed: the address the containers are published on, not 127.0.0.1 -
# provisioning an image on ff-apache02 and then probing this node's localhost would print "nothing
# listening" (or, worse, answer from a leftover local process) while the real victim stayed untested.
target_host() { [ -n "$SSH" ] && printf '%s' "${SSH#*@}" || printf '127.0.0.1'; }

tag_for() { [ "$1" = vuln ] && printf '%s' "$TAG_VULN" || printf '%s' "$TAG_PATCHED"; }
port_for() { [ "$1" = vuln ] && printf '%s' "$VULN_PORT" || printf '%s' "$PATCHED_PORT"; }

# ---------------------------------------------------------------------------
# 1. Regenerate the arm specs from the store, then stage the build context.
# ---------------------------------------------------------------------------
"$PYTHON" build-vhost.py                    # -> tmp/arms/{vuln,patched}.json, app/expected-answers.json
"$PYTHON" build-vhost.py --check            # and prove the tree matches the store

if [ "${RUNTIME:-podman}" != "none" ] || [ -n "$SSH" ]; then
    mkdir -p "$STAGE/app/arms" "$STAGE/saml"
    cp Containerfile "$STAGE/Containerfile"
    cp app/panos.py app/expected-answers.json "$STAGE/app/"
    cp tmp/arms/vuln.json tmp/arms/patched.json "$STAGE/app/arms/"
    cp saml/sign.py saml/assertion.xml saml/response_forged.xml saml/response_signed.xml \
       saml/response_signed.template.xml "$STAGE/saml/"
fi

# ---------------------------------------------------------------------------
# 2/3. Build both arms and run both containers, through ssh+podman, with a local runtime, or by
#      running the checkout's own panos.py (SSH= RUNTIME=none).
# ---------------------------------------------------------------------------
if [ -n "$SSH" ]; then
    REMOTE_STAGE=/tmp/ff-panos-0342-stage
    SSH_CMD=(ssh -i "$SSH_KEY" -o StrictHostKeyChecking=no -o BatchMode=yes "$SSH")
    build() { # <arm>
        echo "building localhost/ff-panos-0342:$(tag_for "$1") on $SSH (podman)"
        "${SSH_CMD[@]}" "sudo -n rm -rf $REMOTE_STAGE && sudo -n mkdir -p $REMOTE_STAGE \
            && sudo -n tar -C $REMOTE_STAGE -xf -" < <(tar -C "$STAGE" -cf - .)
        "${SSH_CMD[@]}" "sudo -n podman build --build-arg ARM=$1 \
            -t localhost/ff-panos-0342:$(tag_for "$1") $REMOTE_STAGE" | tail -3
    }
    run() { # <arm>
        echo "starting ff-panos-0342-$1 on ${SSH}:$(port_for "$1")"
        "${SSH_CMD[@]}" "sudo -n podman rm -f ff-panos-0342-$1 >/dev/null 2>&1 || true; \
            sudo -n podman run -d --name ff-panos-0342-$1 -p $(port_for "$1"):80 \
            localhost/ff-panos-0342:$(tag_for "$1") >/dev/null"
    }
    remote() { "${SSH_CMD[@]}" "$1"; }
    wait_for() { # <port>
        local port=$1
        for _ in $(seq 1 60); do
            if remote "(sudo -n ss -ltn || ss -ltn) | grep -q ':${port} '" 2>/dev/null; then return 0; fi
            sleep 0.5
        done
        echo "nothing listening on ${SSH}:${port}" >&2
        remote "sudo -n podman logs --tail 20 ff-panos-0342-vuln 2>&1 | tail -25" >&2 || true
        return 1
    }
elif [ "$RUNTIME" != "none" ]; then
    build() {
        echo "building localhost/ff-panos-0342:$(tag_for "$1") with $RUNTIME"
        "$RUNTIME" build --network host --build-arg "ARM=$1" \
            -t "localhost/ff-panos-0342:$(tag_for "$1")" -f "$STAGE/Containerfile" "$STAGE"
    }
    run() {
        "$RUNTIME" rm -f "ff-panos-0342-$1" >/dev/null 2>&1 || true
        "$RUNTIME" run -d --name "ff-panos-0342-$1" -p "$(port_for "$1"):80" \
            "localhost/ff-panos-0342:$(tag_for "$1")" >/dev/null
    }
    remote() { eval "$1"; }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" && return 0
            sleep 0.5
        done
        echo "nothing listening on 127.0.0.1:${port}" >&2
        "$RUNTIME" logs --tail 20 "ff-panos-0342-$1" >&2 || true
        return 1
    }
else
    # No image: run the checkout's own app on the same ports, so the recorded evidence is produced by
    # the file the Containerfile copies (`app/panos.py`) rather than by a copy of it.
    build() {
        echo "checking app/panos.py for arm $1 (--self-test, the same command the Containerfile runs)"
        "$PYTHON" "$PWD/app/panos.py" --arm "$1" --spec "$PWD/tmp/arms/$1.json" --self-test | tail -3
    }
    run() {
        echo "starting app/panos.py --arm $1 on 127.0.0.1:$(port_for "$1")"
        pkill -f "app/panos.py --arm $1" >/dev/null 2>&1 || true
        setsid "$PYTHON" "$PWD/app/panos.py" --arm "$1" --spec "$PWD/tmp/arms/$1.json" \
            --host 127.0.0.1 --port "$(port_for "$1")" --access-log - \
            > "/tmp/ff-panos-0342-$1.log" 2>&1 < /dev/null &
    }
    remote() { eval "$1"; }
    wait_for() {
        local port=$1
        for _ in $(seq 1 60); do
            curl -sf -o /dev/null --max-time 2 "http://127.0.0.1:${port}/" && return 0
            sleep 0.5
        done
        echo "nothing listening on 127.0.0.1:${port}" >&2
        cat "/tmp/ff-panos-0342-$1.log" >&2 || true
        return 1
    }
fi

stage_marker() { :; }   # the staging happened above; kept so the build path reads the same in all three

for arm in vuln patched; do
    build "$arm"
done
[ "$BUILD_ONLY" = "--build-only" ] && exit 0

for arm in vuln patched; do
    run "$arm"
    wait_for "$(port_for "$arm")"
done
# ---------------------------------------------------------------------------
# 4. The answers, printed so provisioning and the recorded evidence agree: the exploit request on both
#    arms (the counterfactual - a forged assertion, a session on one arm and `SAMLResponse is invalid`
#    on the other), the signed assertion on both arms (the negative control: the patched arm must still
#    accept what its IdP key signed), and `/` on both arms (a normal request still gets the portal).
#    Same probes, same code path as `lab/panos-0342/poc.py`, whose full matrix is the recorded run.
# ---------------------------------------------------------------------------
echo
for arm in vuln patched; do
    "$PYTHON" poc.py check --target "http://$(target_host):$(port_for "$arm")" --arm "$arm" \
        | sed -n '1,12p;/verdict/p'
    echo
done
