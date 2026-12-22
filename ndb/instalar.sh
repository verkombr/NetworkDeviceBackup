#!/usr/bin/env bash
# Instala ou atualiza o ndb a partir desta pasta. Pode rodar quantas vezes precisar.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
[ "$(id -u)" = 0 ] || { echo "Rode com sudo: sudo bash $0"; exit 1; }

GO_VERSAO=1.27.5
declare -A GO_SHA=(
  [amd64]=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
  [arm64]=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb
)

faltam=()
for p in git gcc curl; do command -v "$p" >/dev/null || faltam+=("$p"); done
[ -e /usr/include/stdlib.h ] || faltam+=(libc6-dev)
if [ ${#faltam[@]} -gt 0 ]; then
  echo "==> Instalando: ${faltam[*]}"
  apt-get update -qq && apt-get install -y -qq "${faltam[@]}" ca-certificates >/dev/null
fi

mkdir -p /opt/ndb/bin
GO=/opt/ndb/go/bin/go
if command -v go >/dev/null && [ "$(printf '%s\n' 1.26 "$(go env GOVERSION | sed 's/^go//')" | sort -V | head -1)" = 1.26 ]; then
  GO=$(command -v go)
elif [ "$($GO env GOVERSION 2>/dev/null || true)" != "go$GO_VERSAO" ]; then
  case "$(uname -m)" in x86_64) arq=amd64;; aarch64) arq=arm64;; *) echo "Arquitetura não suportada: $(uname -m)"; exit 1;; esac
  echo "==> Baixando o compilador Go $GO_VERSAO (só na primeira vez)"
  tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
  curl -fsSL -o "$tmp/go.tgz" "https://go.dev/dl/go$GO_VERSAO.linux-$arq.tar.gz"
  echo "${GO_SHA[$arq]}  $tmp/go.tgz" | sha256sum -c --quiet
  rm -rf /opt/ndb/go && tar -C /opt/ndb -xzf "$tmp/go.tgz"
fi

VERSAO=$(git -c safe.directory='*' log -1 --format='%h de %cd' --date=format:'%d/%m/%Y' 2>/dev/null || echo local)
echo "==> Compilando $VERSAO (a primeira vez leva alguns minutos)"
GOCACHE=/opt/ndb/cache GOTOOLCHAIN=local GOFLAGS=-mod=vendor CGO_ENABLED=1 \
  "$GO" build -buildvcs=false -trimpath -ldflags "-s -w -X 'main.versao=$VERSAO'" -o /opt/ndb/bin/ndb.novo .

id ndb >/dev/null 2>&1 || useradd --system --home-dir /var/lib/ndb --shell /usr/sbin/nologin ndb
install -d -o ndb -g ndb -m 700 /var/lib/ndb
install -d -o root -g ndb -m 770 /etc/ndb
if [ ! -e /etc/ndb/ndb.env ]; then
  (umask 027; cat > /etc/ndb/ndb.env <<ENV
NDB_DADOS=/var/lib/ndb
NDB_CHAVE=/etc/ndb/chave
NDB_PORTA=5050
# auto = HTTPS com certificado próprio; nao = HTTP sem criptografia
NDB_TLS=auto
TZ=America/Sao_Paulo
# Quem pode abrir o ndb, separado por vírgula (inclua o Zabbix). Vazio = todos
NDB_REDES=
# Para o Zabbix ler /zabbix e /info, no cabeçalho X-API-Token
NDB_INFO_TOKEN=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
ENV
  )
  chown root:ndb /etc/ndb/ndb.env
fi

cat > /usr/local/bin/ndb <<'CMD'
#!/usr/bin/env bash
# Executa o ndb com as configurações e o usuário do serviço.
set -euo pipefail
[ "$(id -u)" = 0 ] || exec sudo "$0" "$@"
set -a; . /etc/ndb/ndb.env; set +a
if [ "${1:-}" = importar-v1 ]; then
  # Precisa ler os arquivos da v1, então roda como root e devolve a posse no fim.
  systemctl stop ndb
  trap 'chown -R ndb:ndb /var/lib/ndb; [ ! -e /etc/ndb/chave ] || chown ndb:ndb /etc/ndb/chave; systemctl start ndb' EXIT
  /opt/ndb/bin/ndb "$@"
else
  cd /var/lib/ndb
  runuser -u ndb -- /opt/ndb/bin/ndb "$@"
fi
CMD
chmod 755 /usr/local/bin/ndb
install -m 644 ndb.service /etc/systemd/system/ndb.service

[ ! -e /opt/ndb/bin/ndb ] || cp -p /opt/ndb/bin/ndb /opt/ndb/bin/ndb.anterior
mv /opt/ndb/bin/ndb.novo /opt/ndb/bin/ndb
systemctl daemon-reload
systemctl enable -q ndb
echo "==> Reiniciando (espera backups em andamento por até 1 minuto)"
systemctl restart ndb

. /etc/ndb/ndb.env
esquema=https; [ "$NDB_TLS" != nao ] || esquema=http
for _ in $(seq 20); do
  if curl -fsk -o /dev/null "$esquema://127.0.0.1:$NDB_PORTA/saude"; then
    echo "==> Pronto: $esquema://$(hostname -I | awk '{print $1}'):$NDB_PORTA"
    exit 0
  fi
  sleep 1
done
echo "O ndb não respondeu. Últimas linhas do log:"
journalctl -u ndb -n 20 --no-pager || true
if [ -e /opt/ndb/bin/ndb.anterior ]; then
  echo "==> Voltando para a versão anterior"
  mv /opt/ndb/bin/ndb.anterior /opt/ndb/bin/ndb && systemctl restart ndb
fi
exit 1
