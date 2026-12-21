#!/bin/sh
# /awv/userfiles/default.aspx - content staged in the AWV web server's userfiles directory.
# Built by lab/micollab-155111/gen_store_entry.py for CVE-2026-155111; installed by the Containerfile into /app/userfiles.
echo "<html><head><title>AWV</title></head><body>"
echo "content: /awv/userfiles/default.aspx"
echo "executed as: $(id)"
echo "</body></html>"
