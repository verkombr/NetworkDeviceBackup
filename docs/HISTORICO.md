# Histórico do projeto — evolução das versões

Linha do tempo do software de backup de firewalls da Verkom (tudo no mesmo
servidor `firewallbkp`):

| Versão | Portas / dir | Stack | Estado |
|---|---|---|---|
| **v1 — FortiBackup** | `:5000` · `/opt/fortibackup` | Flask + SQLite + Git + APScheduler (este repo) | 🟢 **Produção** — rotina diária ativa |
| v2 — FortiBackup BETA | `:5001` · `/opt/fortibackupBETA` | v1 + auth (bcrypt/sessão), senhas cifradas (Fernet), GET→POST, usuários, tema, git gc | ⚪ Parada (scheduler off por design de BETA) |
| v3 — FortiBackup NEXT | `:5002` · `/opt/fortibackupNEXT` | backend Flask + novo front SPA (login `/sign-in`) | 🔴 Agendador parado desde 2026-08 (último backup 28/08/2026) |
| NetVault | `:40280` · `/opt/backupsystem` | FastAPI + React + PostgreSQL + Redis + Celery (worker/beat), Docker | 🟡 Desenvolvimento/piloto — 1º firewall (A2F) com fluxo real ok |

## v2 (BETA) — o que foi adicionado sobre a v1
- **Autenticação** usuário/senha (bcrypt + sessão); rotas protegidas
  (só `/login`, `/info`, `/healthz` abertos — `/info` deveria ter token);
- **Senhas cifradas** (Fernet, chave `.fernet_key`) em vez de texto puro;
- **GET→POST** em delete/backup + confirmação no front;
- CRUD de usuários (super admin), tema claro/escuro por usuário;
- Performance: `git gc` no repo (4,3 GB → 703 MB; `git log` 32 s → 0,4 s),
  WAL no SQLite + índices, Flask `threaded=True`;
- Sanitização de nome/IP/commit hash (whitelist).
- Documentado em: `RETOMADA_FORTIBACKUP_BETA` (wiki interna).

## v3 (NEXT) — o que mudou
- Front novo (SPA com `/sign-in`);
- Inventário levemente divergente da v1 (207 vs 208 firewalls; alguns IPs
  diferentes — ex.: Creche Sakata já estava atualizada na v3);
- **Nunca assumiu a rotina**: o agendador parou em agosto/2026 e a v1
  continuou executando os backups diários.

## Lições de migração (para quem for promover v3/NetVault)
1. Migrar o **inventário** (firewalls/grupos/proxies/credenciais) da v1 e
   validar contra o inventário de monitoramento (Zabbix) — houve drift real
   entre as versões (IPs desatualizados em ambas);
2. **Migrar/continuar o repo git** de `backups/` para manter o histórico de
   versões (não recriar do zero — perde anos de snapshots);
3. Só dar o switch do agendamento quando a nova versão tiver N dias de
   rotina verde;
4. Apagar/desligar as instâncias antigas após o switch.
