#!/usr/bin/env bash
set -euo pipefail

echo "[+] VAPT Auto (ALPHA) - ideally run on Kali Linux"
echo "[+] Installing VAPT Auto recommended tools (Kali/Debian apt)..."
if command -v apt >/dev/null 2>&1; then
  sudo apt update
  sudo apt install -y python3 nmap whatweb nikto nuclei curl gobuster ffuf sqlmap dnsutils openssl

  # Trivy: container image / filesystem / repo / IaC vulnerability scanner
  if ! command -v trivy >/dev/null 2>&1; then
    echo "[+] Installing Trivy..."
    sudo apt install -y wget gnupg lsb-release
    wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.asc \
      | sudo gpg --dearmor -o /usr/share/keyrings/trivy.gpg
    echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb $(lsb_release -sc) main" \
      | sudo tee /etc/apt/sources.list.d/trivy.list >/dev/null
    sudo apt update
    sudo apt install -y trivy
  fi
else
  echo "[!] apt not found. Install tools manually for your distro."
  exit 1
fi

echo "[+] Done. Run: python3 vapt_auto.py --url https://target --authorized"
