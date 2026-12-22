# API / Rotas — FortiBackup v1

Todas as rotas são **HTML (redirect) ou JSON**, sem auth na v1.
Base: `http://<host>:5000`.

| Método | Rota | Descrição |
|---|---|---|
| GET | `/` | UI principal (tabela de firewalls com status, grupos, proxies, settings) |
| POST | `/add_fw` | Cria firewall (`name, group_id, ip, port, proxy_id, custom_user, custom_password`) e **dispara backup imediato** |
| POST | `/edit_fw` | Edita firewall (`fw_id` + campos). Se nome/IP mudam, o arquivo git antigo fica "órfão" (o novo nome/IP passa a ser usado) |
| GET | `/delete_fw/<id>` | Exclui firewall do banco (o `.conf` permanece no repo git — **não** é removido) |
| POST | `/add_group` | Cria grupo (duplicado é ignorado com warning no log) |
| POST | `/edit_group` | Renomeia grupo |
| GET | `/delete_group/<id>` | Exclui grupo; firewalls órfãos vão para `Default`; grupo `Default` é protegido |
| POST | `/add_proxy` | Cria proxy (`name, ip, user, password`) |
| POST | `/edit_proxy` | Edita proxy (senha só atualiza se preenchida) |
| GET | `/delete_proxy/<id>` | Exclui proxy; firewalls que usavam ficam sem proxy |
| POST | `/update_settings` | Atualiza `GlobalSettings` (user/pass padrão) |
| GET | `/backup_now/<id>` | Dispara backup manual de 1 firewall (assíncrono via executor) |
| GET | `/backup_all` | Dispara backup de todos os firewalls (assíncrono) |
| GET | `/versions/<id>` | Página de histórico: commits que tocam `<nome>_<ip>.conf` |
| GET | `/view_file/<id>/<commit>` | Conteúdo do `.conf` naquela versão (`git show <commit>:<file>`) |
| GET | `/download_file/<id>/<commit>` | Download da versão (`<nome>_<sha7>.conf`) |
| GET | `/info` | **API JSON** para monitoramento: lista `[{host, group, ip, status, last_update, message}]` |

## Exemplo — `/info`
```json
[
  {"host": "FW-EXEMPLO", "group": "CLIENTE-EXEMPLO", "ip": "192.0.2.1",
   "status": "Success", "last_update": "2026-12-22 06:05:45",
   "message": "Backup updated"}
]
```
Consumo típico (Zabbix/outras integrações):
`curl -s http://<host>:5000/info | jq '.[] | select(.status!="Success")'`

## Observações
- Ações destrutivas usam **GET** na v1 (melhorado na v2 — ver HISTORICO.md);
- `view_file`/`download_file` passam o hash diretamente para `git show` —
  risco de injeção de argumento git (ver SEGURANCA.md);
- `/info` vaza o inventário completo sem autenticação.
