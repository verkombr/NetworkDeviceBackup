# Arquitetura — FortiBackup v1

## Visão geral

Aplicação **monolítica em um único arquivo** (`app.py`, ~420 linhas) em
Python 3 + Flask, sem API REST separada: as rotas HTML servem a UI e também
expondo a ação (padrão Flask clássico). Roda como processo systemd com um
scheduler em background na mesma thread pool do Python.

```
            ┌──────────────────────────── processo (systemd, root) ───────────────────────────┐
            │  Flask (0.0.0.0:5000)                                                           │
            │   ├── Rotas HTML/JSON (UI + /info)                                              │
            │   └── APScheduler BackgroundScheduler (job: run_all_backups, every 24h)         │
            │            │                                                                    │
            │            ▼                                                                    │
            │  ThreadPoolExecutor (max_workers=3) → perform_backup(fw_id) por firewall        │
            │            │                                                                    │
            │            ├── SQLite: firewalls.db (firewalls, groups, proxies, settings)      │
            │            └── Git:   backups/  (repo único; 1 .conf por firewall)              │
            └────────────┼────────────────────────────────────────────────────────────────────┘
                         │ SSH (netmiko, device_type=fortinet)
                    ┌────┴─────────────────────┐
                    │ Direto no FW             │ ou via Proxy (paramiko direct-tcpip)
                    └──────────────────────────┘
```

## Modelo de dados (SQLite — `firewalls.db`)

| Tabela | Colunas | Observações |
|---|---|---|
| `GlobalSettings` | `id`, `default_user`, `default_password` | Sempre a linha `id=1`. Fallback de credenciais quando o firewall não tem user/pass próprios. Criada no boot com `admin`/`password`. |
| `Group` | `id`, `name` (unique) | Organiza firewalls na UI. O grupo `Default` é indeletável (serve de destino de órfãos). |
| `Proxy` | `id`, `name` (unique), `ip`, `user`, `password`, `port=22` | Jump host SSH. **Senha em texto puro** (ver SEGURANCA.md). |
| `Firewall` | `id`, `name`, `ip`, `port=22`, `group_id→`, `custom_user?`, `custom_password?`, `proxy_id→?`, `last_status`, `last_update`, `last_message` | `name+ip` identificam o arquivo de backup (`<name>_<ip>.conf`). `last_status` ∈ {Pending, Running, Success, Fail}. |

### Resolvendo credenciais (`get_creds`)
`custom_user/custom_password` do firewall → senão `GlobalSettings` → senão
`admin`/vazio. Ou seja: a maioria dos FWs usa as credenciais globais
(ex.: usuário dedicado `backup` com permissão apenas de leitura/backup).

## Fluxo de backup (`perform_backup`)

1. `last_status=Running` + commit.
2. **Conexão** (máx. **3 tentativas**, 5s de intervalo):
   - **Sem proxy:** `netmiko.ConnectHandler(device_type='fortinet', host, port, user, pass, ...)`.
   - **Com proxy:** `paramiko.SSHClient` conecta no jump → `transport.open_channel("direct-tcpip", (fw.ip, fw.port))` → `time.sleep(5)` → `ConnectHandler(..., sock=channel)`.
   - Parâmetros-chave do Netmiko (descobertos empiricamente, ver comentários no código):
     - `global_delay_factor=4` no login — fator 2 falha no login (Virtual Domain), 5 trava a conexão;
     - `fast_cli=False`, `global_cmd_verify=False`;
     - timeouts generosos: `timeout/conn_timeout/banner_timeout/auth_timeout = 120s`;
     - `session_log=debug_<nome>.log` — grava a sessão completa para diagnóstico de falhas.
3. **Pós-login:** `global_delay_factor=1` (acelera), envia ENTER para prompt limpo
   e desativa paginação:
   ```
   config system console
   set output standard
   end
   ```
4. **Download:** `show full-configuration` com `read_timeout=600s`.
   Config com `< 50` bytes ⇒ exceção "Backup vazio/curto" (conta como falha).
5. **Persistência (`save_to_git`):**
   - arquivo: `backups/<nome>_<ip>.conf`;
   - compara conteúdo atual vs. novo (`strip()`);
   - se mudou: escreve, `repo.index.add([file])`, `git commit "Update <nome> - <data>"` → mensagem `Backup updated`;
   - se igual: `No changes`, sem commit.
6. **Status final:** `Success` (+mensagem) ou, após 3 falhas, `Fail` +
   `last_message="Error: <exceção>[:200]"`.
7. O scheduler noturno roda `run_all_backups()`: lista todos os firewalls e
   submete cada um ao executor (3 em paralelo). Com ~200 firewalls, a rotina
   inteira leva de ~40 min a 1h+ (ver logs de produção: 06:00–07:05).

> **Efeito prático:** cada mudança em qualquer firewall vira um commit
> datado no repo — o histórico Git é, na prática, o banco de versões.
> Diferenças entre versões: `git log -p` / `git diff <sha1> <sha2> -- <arquivo>`.

## Agendamento
- `APScheduler` `BackgroundScheduler`, job `interval=24h` a partir do
  **boot** (não há ancora de hora fixa — a cada restart do serviço o
  cronômetro reinicia; a janela observada em produção é ~06:00 BRT porque o
  serviço reinicia pouco e/ou é reiniciado à noite).
- O processo Flask roda com `use_reloader=False` para não duplicar o
  scheduler.

## UI (templates)
- `index.html`: página única (Bootstrap 5 + FontAwesome via CDN) com seções
  ancoradas: firewalls (tabela com status/último update/acções: backup agora,
  versões, editar, excluir, novo), grupos, proxies e "Global Settings"
  (modal). Tudo via formulários POST/GET clássicos.
- `versions.html`: tabela de commits de um firewall (data, mensagem, hash)
  com links `ver` (mostra o `.conf` daquela versão) e `baixar`
  (`Content-Disposition: attachment`, nomeado `<nome>_<sha7>.conf`).

## Limitações conhecidas do design v1
- 1 processo = web + scheduler + workers: um `git commit` num FW grande
  bloqueia aquela thread do pool, não a web (Flask é threaded por padrão),
  mas a fila de backups atrasa em cadeia;
- `global_delay_factor` e timeouts fixados para o perfil dos FortiGates da
  base (firmware ~6.x/7.x); dispositivos muito diferentes podem precisar de
  ajuste;
- `Repo(BACKUP_DIR)` é reaberto a cada operação git (sem cache);
- sem autenticação/autorização (ver SEGURANCA.md).
