# Segurança — pendências conhecidas da v1

Este documento lista as fraquezas **conscientes** da v1 e o que cada versão
posterior fez/propõe.

## 🚨 Incidente 2026-12-22 — senha global exposta no HTML (confirmado)

A senha padrão dos FortiGates (`GlobalSettings.default_password`) era
renderizada **em texto puro no HTML da página inicial**
(`value="{{ settings.default_password }}"` no modal de Global Settings), e a
página não exigia login — bastava ver o código-fonte. **Correções aplicadas
em produção (e incluídas neste repo)**:

1. **Login em todas as páginas** — `before_request` com Basic Auth
   (usuário/senha em `/etc/fortibackup.env`, hash via
   `werkzeug.check_password_hash`); sem login configurado a web responde 503
   e os backups agendados continuam.
2. **Senha global saiu do HTML** — o campo em *Config* abre **vazio**
   (`placeholder="Em branco = manter a senha atual"`); em branco no POST
   preserva a senha atual; a senha nunca mais é enviada ao navegador.
3. **`/info` protegido** — exige o mesmo login **ou** o header
   `X-API-Token: $FORTIBACKUP_INFO_TOKEN` (comparação constante
   `hmac.compare_digest`). **Consumidores existentes (ex.: Zabbix lendo
   `/info`) precisam configurar o token no cabeçalho da coleta ou param de
   funcionar.**

O que **não mudou**: rotina de backup, firewalls cadastrados, histórico git e
a senha dos FortiGates (o login web é uma credencial **separada**).

Ações **pendentes** deste incidente:
- ⚠️ **Trocar a senha global nos FortiGates** e em *Config* — a antiga ficou
  visível no HTML;
- **Restringir a porta 5000 à rede do NOC** no firewall interno;
- Melhorias de integridade ainda não feitas: status "Success" sem validar
  conteúdo (falso sucesso em resposta curta >50 bytes), horário fixo do
  agendamento e validação mínima do backup.

## Na v1 (antes do patch)
| # | Problema | Impacto | Mitigação / correção |
|---|---|---|---|
| 1 | **Sem autenticação na web** (UI + ações) | Quem alcançar a porta 5000 cadastra/apaga firewalls, lê configs, dispara backups | **Corrigido** no patch de 2026-12-22 (login Basic via env). v2 (BETA) tinha login próprio com bcrypt. |
| 2 | **`GET /info` público** | Vaza o inventário completo (hosts, IPs, grupos, status, erros) — topologia interna | **Corrigido** no patch de 2026-12-22 (login ou `X-API-Token`). |
| 3 | **Senhas em texto puro** no SQLite (`Proxy.password`, `Firewall.custom_password`, `GlobalSettings`) | Dump do `firewalls.db` = credenciais de todos os FWs/proxies | v2: cifra com Fernet (`.fernet_key` protege a chave). |
| 4 | **Ações destrutivas via GET** (`/delete_fw`, `/delete_group`, `/delete_proxy`, `/backup_now`, `/backup_all`) | CSRF com link/imagem disfarçados; `backup_all` gasta CPU/SSH à toa | v2: GET→POST + confirmação. |
| 5 | **`commit_hash` não sanitizado** em `/view_file/<id>/<commit>` → `git show "<commit>:<file>"` | Injeção de argumento git (ex.: `commit="HEAD; rm -rf /"`? na prática GitPython usa argv list, o risco é path/revision exótico; mesmo assim, input não validado) | v2: whitelist do hash. |
| 6 | **`fw.name` controlado pelo usuário** forma o nome de arquivo `<name>_<ip>.conf` | Nome com `/` quebra/escapa o path no repo | v2: whitelist `[A-Za-z0-9._ -]` (obs.: rejeita acento/cedilha — grupos antigos com acento ficaram ineditáveis pelo form novo). |
| 7 | Serviço roda como **root** | Superfície de privilégio | Rodar com usuário dedicado (apenas o repo git precisa de permissão). |
| 8 | `paramiko.AutoAddPolicy()` | Aceita qualquer host key do proxy (MITM na LAN) | Validar host key conhecida (baixa prioridade em rede controlada). |
| 9 | `session_log` grava a **sessão SSH completa** (inclui o prompt após o login) em `debug_*.log` no diretório do app | Logs podem conter fragmentos sensíveis da config; crescem sem limite (GBs em produção) | Rotação/limpeza periódica; o `.gitignore` deste repo já exclui. |
| 10 | Sem HTTPS | Tráfego em claro na LAN (senhas do proxy em POST) | Revers proxy com TLS ou restrito a rede confiável. |

## Correções presentes neste repo
- `.gitignore` protege `firewalls.db*`, `backups/`, `venv/`, `debug_*.log`,
  `.env`, `.fernet_key` — **nenhum dado entra no git do código**;
- `.dev/teste_manual_v2.py` entregue **sanitizado** (IPs e senhas substituídos
  por placeholders) — a versão original continha credenciais reais.

## Recomendações de curto prazo (sem trocar de versão)
1. Criar usuário SSH `backup` **só-leitura** nos FortiGate (permissão mínima:
   `get`/`show`) — a v1 já usa usuário dedicado em vários clientes;
2. Firewall interno: porta 5000 somente para a sub-rede de NOC;
3. Copiar `firewalls.db` + `backups/` semanalmente para outro host;
4. Agendar `git gc` + limpeza de `debug_*.log` (rotação por data).
