# 🛡️ NetworkDeviceBackup

### Backup versionado de firewalls FortiGate *(FortiBackup v1)*

![Python](https://img.shields.io/badge/Python-3.10+-3776ab?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1-000?logo=flask&logoColor=white)
![Netmiko](https://img.shields.io/badge/Netmiko-4.6-2f9c54)
![GitVersioned](https://img.shields.io/badge/Backups-Versionados%20em%20Git-f05032?logo=git&logoColor=white)
![Status](https://img.shields.io/badge/Projeto-Ativo%20em%20Produção-brightgreen)

Sistema web (Flask) para orquestrar **backups diários e versionados** de
firewalls FortiGate (desenhado para escalar a outros fabricantes de rede via
`device_type`). Baixa a configuração completa de cada firewall via SSH
(`show full-configuration`), grava em um repositório Git e expõe na interface
o status, o histórico de versões e o download de qualquer versão anterior.

> 📦 **Este repositório é público e não contém NENHUM dado operacional**:
> não há banco de dados, inventário de firewalls, senhas, IPs de clientes
> nem configurações baixadas. Tudo isso vive em `firewalls.db` e `backups/`
> no servidor (ambos em `.gitignore`). Ao adicionar scripts ou arquivos de
> teste, **nunca** incluir credenciais ou endereços reais — mantenha
> placeholders, como em `.dev/teste_manual_v2.py`.

## Versão nova: ndb

A pasta [`ndb/`](ndb/README.md) traz o sucessor desta v1, reescrito em Go, que roda
ao lado dela na porta 5050. O restante deste arquivo descreve a v1 (`app.py`, porta 5000).

Próximos passos e a integração com o token-gateway: [docs/ROADMAP.md](docs/ROADMAP.md).

## Recursos

- Cadastro de **firewalls**, **grupos** e **proxies** (jump hosts SSH);
- Backup **agendado diário** (APScheduler, intervalo de 24h) ou manual
  (individual / todos);
- Conexão **direta** ou **via proxy** (túnel `direct-tcpip` paramiko);
- **Versionamento Git**: cada firewall vira um arquivo `<nome>_<ip>.conf`
  num único repo; commit automático **apenas quando há mudança**;
- Histórico por firewall com **visualização e download** de qualquer commit;
- Status por firewall (`Pending` / `Running` / `Success` / `Fail`) + última mensagem;
- API JSON em `/info` (integração com monitoramento) — **protegida por
  login ou header `X-API-Token`**;
- 🔐 **Login (Basic Auth) em todas as páginas web** — credenciais em
  `/etc/fortibackup.env` (fora do código e do git); o campo de senha global
  dos FortiGates **não é mais enviado ao navegador** (em branco = mantém a
  atual);
- Logs de sessão Netmiko por firewall (`debug_<nome>.log`) para diagnóstico.

## Estrutura do repositório

```
NetworkDeviceBackup/
├── app.py                  # Aplicação completa (Flask): modelos, backup, rotas, scheduler
├── templates/
│   ├── index.html          # UI principal (Bootstrap 5): firewalls, grupos, proxies, settings
│   └── versions.html       # Histórico de versões de um firewall
├── .dev/
│   └── teste_manual_v2.py  # Script de teste manual de conexão via proxy (credenciais em placeholder)
├── docs/
│   ├── ARQUITETURA.md      # Como funciona por dentro (fluxo, modelos, git, conexões)
│   ├── API.md              # Rotas/endpoints completos
│   ├── DEPLOY.md           # Instalação e operação em produção (systemd)
│   ├── HISTORICO.md        # Evolução do projeto: v1 → v2 (BETA) → v3 → NetVault
│   └── SEGURANCA.md        # Pendências de segurança conhecidas e recomendações
├── requirements.txt
├── fortibackup.service     # Unit systemd de produção
├── fortibackup-login.conf  # Drop-in systemd: carrega /etc/fortibackup.env
└── fortibackup.env.example # Modelo do env (login web + token /info) — o real nunca vai ao git
```

## Como funciona (resumo)

1. O scheduler dispara `run_all_backups()` a cada 24h (ou o operador clica
   "Backup" na UI).
2. Para cada firewall, um worker (ThreadPool, 3 concorrentes) abre SSH com
   netmiko (`device_type=fortinet`) — direto ou atravessando o proxy.
3. Desativa a paginação (`config system console` → `set output standard` →
   `end`) e baixa `show full-configuration` (timeout de leitura de 600s).
4. Se o conteúdo mudou, salva `backups/<nome>_<ip>.conf` e faz
   `git add` + `git commit` ("Update <nome> - <data>").
5. Status e mensagem são gravados no SQLite e exibidos na UI e em `/info`.

Detalhes em [docs/ARQUITETURA.md](docs/ARQUITETURA.md).

## Instalação rápida

```bash
# 1. Código
git clone <este-repo> /opt/fortibackup && cd /opt/fortibackup

# 2. Ambiente
python3 -m venv venv
./venv/bin/pip install -r requirements.txt

# 3. (Opcional) credenciais padrão: a UI cria GlobalSettings(admin/password)
#    no 1º boot — altere em "Global Settings" após iniciar.

# 4. Serviço
cp fortibackup.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now fortibackup
# → app em http://<host>:5000
```

Primeiro boot: cria `firewalls.db` (SQLite), o grupo `Default`, as
`GlobalSettings` padrão e inicializa o repo Git em `backups/`.

## Roadmap — próximos objetivos

- **📌 Backup de outros tipos de dispositivos**: ampliar o escopo para além dos
  FortiGate — **switches e demais equipamentos de rede**. A arquitetura já é
  preparada para isso: o tipo de dispositivo (`device_type` no netmiko), a
  porta e o comando de extração da configuração são por firewall; o caminho
  natural é cadastrar o tipo por dispositivo (p.ex. `cisco`, `juniper`,
  `arista`, `mikrotik`...) e mapear o comando equivalente de `show
  running-config` / `show configuration` por fabricante. O versionamento Git,
  o histórico de versões, o download de snapshots e o agendamento funcionam
  igual para qualquer tipo.
- Evolução já mapeada em [docs/HISTORICO.md](docs/HISTORICO.md)
  (v2 BETA com autenticação, v3, NetVault).

## Aviso de segurança

O patch de segurança de 2026-12-22 (após a confirmação de que a senha global
dos FortiGates vazava no HTML da página inicial) adicionou **login em todas
as páginas**, **campo de senha vazio no formulário** e **`/info` protegido
por token** — detalhes e pendências restantes em
[docs/SEGURANCA.md](docs/SEGURANCA.md); evolução (v2 BETA, v3, NetVault) em
[docs/HISTORICO.md](docs/HISTORICO.md).
