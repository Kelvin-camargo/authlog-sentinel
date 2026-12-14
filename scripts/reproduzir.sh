#!/usr/bin/env bash
# Reproduz o resultado principal: roda a ferramenta no log de exemplo e
# compara a saida com expected/auth_alerts.json. Depois roda os testes.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p output
python3 -m authlog_sentinel examples/auth.log --year 2026 --format json -o output/auth_alerts.json
python3 - <<'PY'
import json, sys
got = json.load(open("output/auth_alerts.json", encoding="utf-8"))
exp = json.load(open("expected/auth_alerts.json", encoding="utf-8"))
if got != exp:
    sys.exit("[FALHA] saida diferente de expected/auth_alerts.json")
rules = sorted(a["rule"] for a in got["alerts"])
print("[OK] saida identica ao esperado:", got["summary"]["alerts"], "alertas", rules)
PY
python3 -m unittest discover -s tests
echo "Reproducao concluida com sucesso."
