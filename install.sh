#!/usr/bin/env bash
set -euo pipefail

echo "[+] Installing VAPT Auto recommended tools (Kali/Debian apt)..."
if command -v apt >/dev/null 2>&1; then
  sudo apt update
  sudo apt install -y python3 nmap whatweb nikto nuclei curl gobuster ffuf sqlmap
else
  echo "[!] apt not found. Install tools manually for your distro."
  exit 1
fi

echo "[+] Done. Run: python3 vapt_auto.py --url https://target --authorized"
