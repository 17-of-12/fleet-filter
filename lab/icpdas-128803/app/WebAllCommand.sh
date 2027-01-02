#!/bin/sh
# WebAllCommand.sh - the program the U-7526M's Tools API runs, as this lane models it.
#
# CVE-2026-128801 names the endpoint (the Tools API) and not the program, and the work-queue entry
# carries no reference code, so the lane declares the program instead of inventing one silently:
# `WebAllCommand.sh` is the web command dispatcher the vendor's own 16.0.3.0 release note names
# (line 17, "the WebAllCommandSh function", filed as CVE-2026-128816), and the declaration is
# recorded in lab/icpdas-128801/gen_store_entry.py's PROVENANCE table. The single-argument call
# shape (`WebAllCommand.sh <function> <value>`) follows the UA I/O User Manual's RESTful style for
# the same web server (`GET /VariableInformation?var0,...`), which the sibling function names in
# TOOLS are taken from.
#
# It is shipped as a real program (installed to /usr/local/bin/WebAllCommand.sh by the
# Containerfile, and used from this directory on a developer host) so that the command the
# vulnerable arm builds really runs, and the evidence is the program's own output rather than a
# string the Python app prints about itself. The output is deliberately a function of its
# arguments and nothing else - no hostname, no date, no uid - which is what lets
# `toolsapi.py --execute` compare the bytes recorded in app/arms/*.json on any base image (alpine's
# busybox sh here, bash or dash on a host) and get the same answer.
#
# "$*" rather than "$1": the shell joins the words of a quoted argument back into one value, and
# app/toolsapi.py's model joins them the same way; printing only $1 would make the model and the
# program disagree on every multi-word value, which is how the fixed arm's quoting stops being
# visible in the evidence.
: "${1:=}"
printf 'WebAllCommand.sh: %s\n' "$*"
