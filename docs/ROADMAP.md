# Roadmap

Situação em 22/12/2026. Os itens de cada parte estão na ordem sugerida.

## Agora: consolidar o ndb

- [ ] Validar em 3 firewalls: um direto, um por proxy e um com VDOM
- [ ] Fazer backup de todos e tratar as falhas
- [ ] Ligar a rotina diária e rodar 7 dias em paralelo com a v1
- [x] Alerta de falha por WhatsApp (falta configurar em Ajustes)
- [x] Coleta pelo Zabbix, sem triggers (falta importar o template)
- [ ] Cópia automática do histórico para outro servidor
- [ ] Teste de restauração em um FortiGate de laboratório
- [ ] Desligar a v1

## Depois: backup pela API do FortiGate

Objetivo: dispensar o SSH nos firewalls que têm API. O acesso SSH aos proxies continua.

- [ ] Testar em um firewall a menor permissão que gera um backup completo pela API,
      comparando com o backup de uma conta `super_admin`
- [ ] Testar por versão do FortiOS: as mais novas usam `POST` no lugar de `GET`
- [ ] Decidir entre um token único e um token só para backup
- [x] Oferecer API ou SSH por firewall (sem troca automática, para não criar mudanças falsas)
- [x] Tratar a troca de método como marco no histórico: o arquivo da API é diferente do
      `show full-configuration`, e a primeira comparação não indica mudança real

### Token único ou separado

| | Um token para tudo | Um token só para backup |
|---|---|---|
| Operação | um cadastro por firewall | dois cadastros por firewall |
| Risco | o token de usuários passa a ter acesso amplo | cada token faz só o seu trabalho |

Recomendação: separado, com os dois guardados no mesmo lugar. **Decisão da equipe:** token com perfil
`super_admin`; falta definir se será o mesmo do token-gateway.

## Integração com o token-gateway

O token-gateway já guarda o acesso à API de cada firewall. A ideia é aproveitá-lo sem
espalhar tokens:

```
ndb ── pede o backup ──► token-gateway ── API ──► FortiGate
 └───────── reserva: SSH direto ou por proxy ────────┘
```

1. **Preparação do token-gateway**
   - [ ] Guardar os tokens cifrados e conferir a identidade de cada firewall
   - [ ] Criar perfis de acesso por aplicação
2. **Backup pelo gateway**
   - [ ] Rota interna para o ndb, com credencial própria e origem restrita
   - [ ] Limite de backups simultâneos
   - [ ] Cadastro de firewalls vinculado entre as duas aplicações
3. **Login único**
   - [ ] Entrar uma vez e abrir as duas aplicações
   - [ ] Permissões separadas: ver, fazer backup e baixar a configuração completa
4. **Portal**
   - [ ] Tela inicial só com as aplicações liberadas para cada usuário

### Regras que não mudam

- A rotina de backup não depende do gateway: se ele parar, o ndb segue por SSH.
- O backup não pode atrasar o envio dos tokens da VPN. Os serviços continuam separados.
- O ndb mantém um administrador local para emergência.
- Baixar a configuração completa é uma permissão à parte e fica registrado.

## Mais adiante

- [ ] Switches e outros equipamentos de rede
- [ ] Relatório de mudanças por cliente
