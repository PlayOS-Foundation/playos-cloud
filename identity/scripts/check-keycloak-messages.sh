#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Keycloak PlayOS login-theme message parity (Sprint 150).
#
# Checks every login/messages/messages_<locale>.properties against
# messages_en.properties: identical key sets, identical {0}/{1} placeholder sets,
# non-empty values, no duplicate keys. Also verifies theme.properties `locales=`
# lists every locale that has a messages file (and vice versa).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
THEME="${KEYCLOAK_THEME_DIR:-$SCRIPT_DIR/../keycloak/themes/playos/login}"
MESSAGES="$THEME/messages"

fail=0
ok()  { printf 'ok   %s\n' "$*"; }
bad() { printf 'FAIL %s\n' "$*" >&2; fail=1; }

[ -d "$MESSAGES" ] || { bad "missing $MESSAGES"; exit 1; }
[ -f "$MESSAGES/messages_en.properties" ] || { bad "missing messages_en.properties"; exit 1; }
[ -f "$THEME/theme.properties" ] || { bad "missing theme.properties"; exit 1; }

python3 - "$MESSAGES" "$THEME" <<'PY' || fail=1
import re
import sys
from pathlib import Path

messages = Path(sys.argv[1])
theme = Path(sys.argv[2])
errors = []
warnings = []

def parse_properties(path):
    data = {}
    with path.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            raw = line.rstrip("\n")
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("!"):
                continue
            if "=" not in raw:
                errors.append("%s:%d: line without '='" % (path.name, lineno))
                continue
            key, value = raw.split("=", 1)
            key = key.strip()
            value = value.strip()
            if key in data:
                errors.append("%s:%d: duplicate key %r" % (path.name, lineno, key))
                continue
            if not value:
                errors.append("%s:%d: empty value for %r" % (path.name, lineno, key))
            data[key] = value
    return data

def placeholders(value):
    return sorted(set(re.findall(r"\{([0-9A-Za-z_]+)\}", value)))

files = sorted(messages.glob("messages_*.properties"))
if not files:
    errors.append("no messages_*.properties files found")
locales = {}
for path in files:
    m = re.match(r"^messages_([A-Za-z0-9_-]+)\.properties$", path.name)
    if not m:
        continue
    locales[m.group(1)] = parse_properties(path)

if "en" not in locales:
    errors.append("missing baseline messages_en.properties")
    en = {}
else:
    en = locales["en"]

for key, value in en.items():
    if not value:
        errors.append("messages_en.properties: empty value for %r" % key)

for code in sorted(locales):
    if code == "en":
        continue
    data = locales[code]
    for key in sorted(en):
        if key not in data:
            errors.append("messages_%s.properties: missing key %r" % (code, key))
            continue
        if placeholders(data[key]) != placeholders(en[key]):
            errors.append("messages_%s.properties: placeholder mismatch for %r (en=%s %s=%s)"
                          % (code, key, placeholders(en[key]), code, placeholders(data[key])))
    for key in sorted(data):
        if key not in en:
            warnings.append("messages_%s.properties: extra key %r not in en" % (code, key))

if "footerTagline" not in en:
    errors.append("messages_en.properties: missing footerTagline key used by footer.ftl")

theme_path = theme / "theme.properties"
list_locales = []
for raw in theme_path.read_text(encoding="utf-8").splitlines():
    stripped = raw.strip()
    if stripped.startswith("locales="):
        list_locales = [x.strip() for x in stripped.split("=", 1)[1].split(",") if x.strip()]
if not list_locales:
    errors.append("theme.properties: missing locales= line")
else:
    for code in sorted(locales):
        if code not in list_locales:
            errors.append("theme.properties: locales= does not list %r (has messages_%s.properties)" % (code, code))
    for code in list_locales:
        if code not in locales:
            errors.append("theme.properties: locales= lists %r but messages_%s.properties is missing" % (code, code))

for w in warnings:
    print("warn  " + w)
for e in errors:
    print("FAIL  " + e)
print("keycloak-messages: %d locale(s), %d keys, %d error(s), %d warning(s)"
      % (len(locales), len(en), len(errors), len(warnings)))
sys.exit(1 if errors else 0)
PY

if [ "$fail" -ne 0 ]; then
    echo "keycloak-messages: FAILED" >&2
    exit 1
fi
ok "theme.properties locales and messages_*.properties key/placeholder parity"
