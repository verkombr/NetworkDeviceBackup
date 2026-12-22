# Deploy — FortiBackup v1

## Produção atual (referência)
| Item | Valor |
|---|---|
| Servidor | host `firewallbkp` (rede interna 172.16.99.0/24) |
| Diretório | `/opt/fortibackup` |
| App | `http://<firewallbkp>:5000/` |
| Serviço | `fortibackup.service` (systemd, `Restart=always`, roda como **root**) |
| Base | ~208 firewalls / ~100 grupos / dezenas de proxies |
| Reposição de dados | **NENHUMA** — `firewalls.db` e `backups/` não estão neste repo |

> Para operar o sistema acima a partir deste código é preciso: (1) clonar o
> repo, (2) reinstalar o venv, (3) restaurar `firewalls.db` e `backups/`
> (snapshot/backup próprio do servidor). Este repo entrega só o software.

## Passo a passo (instalação do zero)

1. **Código**
   ```bash
   git clone <repo> /opt/fortibackup && cd /opt/fortibackup
   ```
2. **Python 3.10+** (produção usa 3.x do distro) e venv:
   ```bash
   python3 -m venv venv
   ./venv/bin/pip install -r requirements.txt
   ```
3. **Git** instalado no sistema (`GIT_PYTHON_GIT_EXECUTABLE=/usr/bin/git` no unit).
   Config local do repo de backups (o app faz `Repo.init` sozinho no 1º boot,
   mas o git precisa saber nome/email para commitar):
   ```bash
   git config --global user.name "fortibackup"
   git config --global user.email "fortibackup@localhost"
   ```
4. **Systemd**
   ```bash
   cp fortibackup.service /etc/systemd/system/
   systemctl daemon-reload
   systemctl enable --now fortibackup
   journalctl -u fortibackup -f
   ```
5. **Acesso à web / token do `/info`** — criar `/etc/fortibackup.env`
   (modelo em `fortibackup.env.example`, **chmod 600**, nunca versionar o
   real):
   ```bash
   install -m 600 fortibackup.env.example /etc/fortibackup.env
   # preencher:
   #   FORTIBACKUP_USER            — usuário do login da web (ex.: noc)
   #   FORTIBACKUP_PASSWORD_HASH   — hash da SENHA DA WEB (não é a senha dos FWs):
   #       ./venv/bin/python -c "from werkzeug.security import generate_password_hash; print(generate_password_hash('SUA-SENHA'))"
   #   FORTIBACKUP_INFO_TOKEN      — token opcional de leitura p/ /info (X-API-Token)
   ```
   e o drop-in que o systemd lê:
   ```bash
   mkdir -p /etc/systemd/system/fortibackup.service.d
   cp fortibackup-login.conf /etc/systemd/system/fortibackup.service.d/
   systemctl daemon-reload && systemctl restart fortibackup
   ```
   A web passa a exigir **Basic Auth em todas as páginas**; sem o env o site
   responde 503 (os backups agendados continuam). `/info` aceita o login ou
   `X-API-Token` — **monitoramentos que leem `/info` (ex.: Zabbix) devem
   configurar o cabeçalho no item de coleta.**
6. **1º acesso:** abrir `http://<host>:5000` (informar usuário/senha da web),
   ir em *Global Settings* e definir as credenciais padrão de backup dos
   FortiGates (o campo de senha abre vazio — em branco preserva a atual);
   depois cadastrar grupos/proxies/firewalls.
7. **Firewall de rede:** liberar a porta 5000 apenas para a rede do NOC
   (ver SEGURANCA.md).

## Operação
- **Status do serviço:** `systemctl status fortibackup`
- **Logs:** `journalctl -u fortibackup -S today` + logs de sessão
  `debug_<firewall>.log` no diretório (úteis quando `last_message` mostra
  timeout/ChannelException).
- **Backup fora do horário:** `curl http://127.0.0.1:5000/backup_all` (ou
  botão na UI).
- **Histórico/diff local:**
  ```bash
  cd /opt/fortibackup/backups
  git log --oneline -- 'ACIPP_192.168.59.1.conf' | head
  git show <sha>:'ACIPP_192.168.59.1.conf' | less
  git diff <sha1> <sha2> -- 'ACIPP_192.168.59.1.conf'
  ```
- **Higiene do repo (feito na v2):** com o tempo o `.git` cresce muito;
  `git gc` reduz drasticamente (experiência BETA: `.git` de 4,3 GB → 700 MB e
  `git log` de 32 s → 0,4 s). Agendar fora do horário.
- **Restauração de um firewall a partir de um backup:** baixar a versão na UI
  (`/download_file/...`) e aplicar via CLI/API do FortiGate
  (`execute restore config`).

## Backup DOS PRÓPRIOS DADOS (importante)
O app protege firewalls, mas os próprios `firewalls.db` e `backups/` devem
ter backup independente (ex.: `rsync`/`restic` para outro host) — sem eles,
perde-se todo o histórico.
