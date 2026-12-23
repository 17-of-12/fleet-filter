# CVE-2026-127507 — Oracle24Shell PoC

Pre-authentication remote code execution in Oracle XML DB (XDB), Oracle Database Free 23.26.3
(x86-64 Linux), via a 16-bit length underflow in the `aws` `Authorization` parser (`qmhParseAuth`)
that produces a single-byte NUL out-of-bounds write.

- Affected: Oracle Database 19.3–19.32, 21.3–21.24, 23.4.0–23.26.3
- Fixed: 19.33+, 23.26.4+, 21.x with the December 2026 CSPU
- Entry: Oracle Net TCP/1521, XDB service `<dbname>XDB` (e.g. `FREEXDB`, `ORCLCDBXDB`),
  `PRESENTATION=HTTP`; no database credentials
- Older listeners may answer the TNS CONNECT with a `RESEND` (packet type 11) first; the client
  retries the CONNECT automatically (needed for 19c).

## Usage

```bash
python3 poc.py --host <target> --cmd 'id' --connections 64 --delay 0.25
```

Only Python 3 standard library. `--cmd` must not contain CR or LF.

The target build is fingerprinted from the Oracle Net NA negotiation response (version record
`00 04 00 05 <4 bytes>`), and the matching build profile is selected automatically.

```bash
# fingerprint a host and probe the vulnerable/fixed response signature
python3 poc.py --probe --host <target>

# derive a build profile (gadgets / BSS scratch) from the target's Oracle binary
python3 poc.py --derive /path/to/oracle --out profile.json

# use a derived profile explicitly (also for builds without a builtin profile)
python3 poc.py --host <target> --profile profile.json --cmd 'id'

# measured Oracle 19.3 lab mode (run on the Docker host with dispatcher PID access)
python3 poc.py --host 127.0.0.1 --port 11521 --service ORCLCDBXDB \
  --profile 19.0.0.0.0 --19c-pid "$(pgrep -f ora_d000_ORCLCDB | head -1)" \
  --cmd 'id > /tmp/pwn19'
```

`--derive` needs the target build's Oracle binary (ELF64 with `.symtab`, e.g.
`/opt/oracle/product/26ai/dbhomeFree/bin/oracle`). It reads `qmhParseAuth` / `qmh_error` from
the symbol table, scans the executable segment for the ROP gadget byte patterns, picks a `.bss`
scratch address, detects the 23.26.4 bounds-check signature (`patched`), and takes the version
from the `RDBMS_<version>` string. The heap-layout constant (`cred_len`, 0x33ec for 23.26.3) is
calibrated per build family; override with `--cred-len`.

## How it works

### Oracle Database Free 23.26.3 strategy

1. Oracle Net TNS `CONNECT` with `(SERVICE_NAME=FREEXDB)(PRESENTATION=HTTP)` and NA negotiation.
2. On each connection, two normal requests (13348 bytes) and then a same-size malicious request
   with `Authorization: aws ":<credential>`. The credential length (`0x33ec`) aligns the NUL
   write to the stream pointer field at `req+0xd8` inside the current request object.
3. When the connection object address ends in `0x60`, zeroing that pointer's low byte makes it
   reference the receive buffer of the current packet; `qmh_error` then calls `[buffer+0x50]`.
4. The receive buffer holds a ROP chain that pivots onto it and runs `execve("/bin/sh", ["-c", cmd])`
   (syscall 59) with a constructed `PATH` environment.

About 1/32 of connections satisfy the alignment, so several connections are prepared and triggered
in sequence (default 64).

### Oracle Database 19.3 measured local strategy

The 19.3 layout uses `conn+0xc0` for the output stream and `conn+0xa0` for the receive-buffer
pointer, so the connection object must end in `0x68`. The local calibrator reads the shared SGA
through the supplied dispatcher `/proc/<pid>/mem`, uses random per-run tags, and requires the
complete measured E transcript before sending anything malformed. It then verifies the payload
request itself reached `E=0` with conn low byte `0x68`; otherwise it returns 2 without reporting
success. This is a same-host lab calibration path, not a general remote 19c grooming strategy.

## Tested

Oracle Database Free 23.26.3.0.0, x86-64 Linux: `id` ran as `uid=54321(oracle)`.
- builtin profile (fingerprinted automatically) and a profile produced by `--derive` both reach
  the same command execution;
- `--probe`: 23.26.3 → `vulnerable-signature`; 23.26.4 → `fixed-signature` (and the exploit
  refuses the 23.26.4 build as unknown; a derived 23.26.4 profile reports `patched`).

Other versions or patch levels need their profile derived from the corresponding Oracle binary:
the gadget and BSS addresses are build specific (non-PIE binary), and the `cred_len` layout
constant may also need calibration.

Oracle Database 19c (19.3.0.0.0, service `ORCLCDBXDB`) was also validated in the lab:
- fingerprint (`19.0.0.0.0`), `--probe` (`vulnerable-signature`) and `--derive` (symbols / gadgets /
  BSS / `patched=false`) work;
- live allocator tracing found and corrected a one-byte calibration error in the tagged probe;
- with a 1,168-byte parsed-header prefill, setup credential length `0x3548`, payload credential
  length `0x3958`, and a connection object ending in `0x68`, the NUL write hit `req+0xd8` and
  the ROP chain ran `id` as `uid=54321(oracle)`.

The 19c mode is deliberately exposed as `--19c-pid`: it requires authorised same-host `/proc`
readback to locate the measured allocator phase and fails closed when that phase is absent.
Fresh SGA restarts select different anchor families, so these phase constants are **not** claimed
as a restart-independent remote grooming schedule.

## Credit

Vulnerability research and analysis: Xint/Theori
(<https://xint.io/blog/oracle24shell-remote-code-execution>, ZDI-26-1268).
Public PoC: <https://github.com/ProbiusOfficial/CVE-2026-127507>.
This is an adjusted version, validated on the lab.

For authorised testing only.
