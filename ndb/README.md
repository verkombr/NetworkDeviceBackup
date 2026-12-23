# ndb

Backup versionado de firewalls FortiGate, direto ou através de proxies SSH.
É o sucessor do FortiBackup v1 e roda ao lado dele, na porta 5050.

## Instalar

Requer Debian ou Ubuntu com systemd e saída para `github.com` e `go.dev`.

```bash
sudo git clone https://github.com/verkombr/NetworkDeviceBackup.git /opt/NetworkDeviceBackup
sudo bash /opt/NetworkDeviceBackup/ndb/instalar.sh
sudo ndb usuario noc            # cria o administrador
sudo ndb importar-v1            # traz cadastro e histórico; a v1 só é lida
```

Abra `https://<servidor>:5050`. O navegador avisa sobre o certificado porque ele é
gerado pelo próprio ndb. Para usar um da empresa, coloque `tls.crt` e `tls.key`
em `/var/lib/ndb`, com dono `ndb`, e reinicie.

Se o repositório for privado, crie uma chave no servidor
(`sudo ssh-keygen -t ed25519`), cadastre a parte pública em *Settings → Deploy keys*
do GitHub, só leitura, e clone com `git@github.com:verkombr/NetworkDeviceBackup.git`.

## Atualizar

```bash
sudo bash /opt/NetworkDeviceBackup/ndb/atualizar.sh
```

Baixa, compila, reinicia e testa. Se a versão nova não responder, volta para a anterior.

## Restringir quem acessa

Em `/etc/ndb/ndb.env`, por exemplo `NDB_REDES=192.0.2.0/24,198.51.100.7`, e depois
`sudo systemctl restart ndb`. Inclua a rede do NOC e o servidor (ou proxy) do Zabbix.

## Convivência com a v1

O backup diário nasce **desligado**. Teste alguns firewalls pela tela e só depois
ligue em *Ajustes*, num horário longe do da v1. Os dois mexem na paginação do console
do FortiGate, e coletas simultâneas no mesmo equipamento podem se atrapalhar.

## Como funciona

- **Coleta:** SSH em Go, com os mesmos métodos de troca de chaves e o mesmo comando
  (`show full-configuration`) da v1. Não há esperas fixas: cada passo segue assim que
  o prompt aparece.
- **API:** o nome do usuário e os IPs de origem ficam em *Ajustes*, e a tela do firewall monta
  o comando pronto. Cada firewall pode usar a API em vez do SSH, com um token do perfil
  `super_admin`, direto ou por proxy. O certificado HTTPS é registrado no primeiro contato
  e conferido antes de o token ser enviado. Não há troca automática para SSH: os formatos
  são diferentes e isso criaria mudanças falsas no histórico.
- **Paralelismo:** 12 ao mesmo tempo, no máximo 3 por proxy. Os dois são ajustáveis.
- **Paginação:** muda o console para `standard` e restaura no fim. Dá para desligar em
  *Ajustes*; aí o ndb só lê e avança página por página.
- **Validação:** só guarda configurações que contêm `config system global` e terminam
  em `end`. Se encolher mais de 40%, guarda e pede conferência.
- **Senha recusada** não é tentada de novo, para não bloquear o usuário no FortiGate.
- **Chave SSH** é registrada no primeiro contato. Se mudar, o backup para antes de
  enviar a senha e pede confirmação.
- **Versões:** um repositório Git por firewall em `/var/lib/ndb/repos`. A comparação
  ignora as senhas cifradas, que o FortiOS muda a cada leitura. Por isso, trocar
  *apenas* uma senha não cria versão, mas o arquivo mais recente sempre a contém.

## Monitoramento

### Zabbix

O template [`zabbix/ndb_template.yaml`](zabbix/ndb_template.yaml) (Zabbix 6.0 ou mais novo)
só coleta dados, sem triggers. Traz os totais e, por firewall, situação, idade do último
backup, duração, tamanho, versões guardadas, modelo, FortiOS e mensagem.

1. *Data collection → Templates → Import* e escolha o arquivo.
2. Crie um host `ndb` com o template. Não precisa de interface nem de agente.
3. Preencha as macros do host: `{$NDB.URL}` (`https://<servidor>:5050`) e `{$NDB.TOKEN}`
   (`NDB_INFO_TOKEN` de `/etc/ndb/ndb.env`).

### API

`GET /info` com o cabeçalho `X-API-Token` (valor em `/etc/ndb/ndb.env`) responde no
formato da v1, com três acréscimos: status `Warning`, `stale` (sem backup bom há mais
de 26 h) e `age_seconds`. `GET /saude` responde `ok`, sem token.

### Resumo por WhatsApp

Em *Ajustes → Resumo por WhatsApp*, informe o endereço base da Evolution Go
(`http://servidor:8080`) e o token da instância, clique em *Buscar grupos*, marque os que
devem receber e escolha o horário (padrão 08:30). O resumo mostra a situação de todos os
firewalls naquele momento. *Enviar resumo agora* manda na hora.
Se o próprio ndb estiver parado, nada é enviado: monitore `/saude` no Zabbix.

## Guardar cópia do próprio ndb

Copie para outro servidor, separadamente:

- `/var/lib/ndb`: cadastro e histórico;
- `/etc/ndb/chave`: sem ela, as senhas gravadas não abrem.

Com o serviço parado, um `rsync` das duas pastas basta.

## Comandos

| Comando | Efeito |
|---|---|
| `sudo ndb usuario <nome> [admin\|leitura]` | cria usuário ou troca a senha |
| `sudo ndb importar-v1` | importa o que ainda não veio da v1 |
| `sudo ndb verificar` | confere a integridade dos históricos |
| `journalctl -u ndb -f` | acompanha o log |

## Desenvolver

```bash
go test ./internal/...   # usa FortiGate e proxy simulados
go build && NDB_TLS=nao ./ndb servir
```

As dependências ficam em `vendor/`. O código de cada parte está em `internal/`:
`fortigate` (SSH), `versoes` (Git), `motor` (fila e agenda), `importar`, `web`.
