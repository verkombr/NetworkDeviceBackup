#!/usr/bin/env bash
# Baixa a versão nova do GitHub e instala.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
[ "$(id -u)" = 0 ] || { echo "Rode com sudo: sudo bash $0"; exit 1; }
# O git roda com o dono da pasta, que é quem tem a chave de acesso ao GitHub.
runuser -u "$(stat -c %U .)" -- git pull --ff-only
exec bash ./instalar.sh
