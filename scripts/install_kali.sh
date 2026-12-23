#!/usr/bin/env bash
# One-shot installer for Kali Linux. Run from the project root:
#   chmod +x scripts/install_kali.sh && ./scripts/install_kali.sh
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi

echo "[1/4] Installation des outils réseau Kali (recommandé)…"
$SUDO apt-get update -y
$SUDO apt-get install -y --no-install-recommends \
  python3 python3-venv python3-pip \
  nmap arp-scan netdiscover fping traceroute tshark tcpdump mtr-tiny iperf3 \
  nikto lynis whatweb snmp openssh-client || true

echo "[2/4] Environnement Python…"
if [ ! -d .venv ]; then python3 -m venv .venv; fi
# shellcheck disable=SC1091
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt

echo "[3/4] Configuration…"
if [ ! -f .env ]; then
  cp .env.example .env
  JWT=$(python -c "import secrets; print(secrets.token_urlsafe(48))")
  KEY=$(python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
  ADMIN_PW=$(python -c "import secrets; print(secrets.token_urlsafe(12))")
  python - "$JWT" "$KEY" "$ADMIN_PW" <<'PY'
import pathlib, sys
jwt, key, pw = sys.argv[1:4]
p = pathlib.Path(".env")
lines = []
for line in p.read_text().splitlines():
    if line.startswith("JWT_SECRET="):
        line = f"JWT_SECRET={jwt}"
    elif line.startswith("BACKUP_ENCRYPTION_KEY="):
        line = f"BACKUP_ENCRYPTION_KEY={key}"
    elif line.startswith("BOOTSTRAP_ADMIN_PASSWORD="):
        line = f"BOOTSTRAP_ADMIN_PASSWORD={pw}"
    lines.append(line)
p.write_text("\n".join(lines) + "\n")
print(f"Mot de passe admin initial : {pw}")
PY
else
  echo ".env déjà présent, conservé tel quel."
fi

echo "[4/4] Tests…"
python -m pytest tests/ -q

echo
echo "=== Installation terminée ==="
echo "IMPORTANT : éditez .env -> AUTHORIZED_NETWORKS avec VOTRE plage autorisée (ex. 192.168.1.0/24)."
echo "  source .venv/bin/activate"
echo "  ./scripts/run_backend.sh      # API sur http://127.0.0.1:8000"
echo "  ./scripts/run_frontend.sh     # Dashboard sur http://127.0.0.1:5173"
