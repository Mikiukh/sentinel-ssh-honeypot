# SentinelSSH

Honeypot SSH de baixa interatividade escrito em Python e Paramiko. Ele captura
IP de origem, porta de origem, usuário e senha tentados, registra um evento JSON
sanitizado, envia alertas opcionais e **sempre rejeita a autenticação**.

O projeto não oferece shell, não executa comandos, não abre SFTP, não aceita
encaminhamento de portas e se recusa a iniciar como `root`.

## Requisitos

- Linux ou outro sistema POSIX
- Python 3.11 ou superior
- Uma conta de usuário comum, sem `sudo`

## Instalação rápida

```bash
cd sentinel-ssh-honeypot
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
```

O programa lê variáveis do ambiente. Para carregar o arquivo `.env` sem
instalar outra biblioteca:

```bash
set -a
source .env
set +a
python -m ssh_honeypot --check
python -m ssh_honeypot
```

O serviço escuta em `0.0.0.0:2222`. Teste a partir de outro terminal:

```bash
ssh -p 2222 usuario@127.0.0.1
```

Digite qualquer senha. O cliente deverá receber falha de autenticação e o
evento aparecerá em `logs/events.jsonl`.

## Configuração

| Variável | Padrão | Função |
| --- | ---: | --- |
| `HONEY_BIND_HOST` | `0.0.0.0` | Endereço local de escuta |
| `HONEY_PORT` | `2222` | Porta alta; valores abaixo de 1024 são rejeitados |
| `HONEY_HOST_KEY_PATH` | `./data/ssh_host_rsa_key` | Chave RSA do honeypot, criada com modo `0600` |
| `HONEY_LOG_PATH` | `./logs/events.jsonl` | Log JSONL criado com modo `0600` |
| `HONEY_MAX_WORKERS` | `32` | Máximo global de conexões simultâneas |
| `HONEY_MAX_CONNECTIONS_PER_IP` | `4` | Máximo simultâneo por IP |
| `HONEY_CONNECTIONS_PER_MINUTE` | `30` | Limite de novas conexões por IP/minuto |
| `HONEY_HANDSHAKE_TIMEOUT` | `10` | Prazo do handshake SSH |
| `HONEY_AUTH_TIMEOUT` | `12` | Prazo para receber a autenticação |
| `HONEY_LOG_MAX_BYTES` | `10485760` | Rotação do log em 10 MiB |
| `HONEY_LOG_BACKUPS` | `5` | Quantidade de logs rotacionados |
| `DISCORD_WEBHOOK_URL` | vazio | Webhook HTTPS do Discord |
| `TELEGRAM_BOT_TOKEN` | vazio | Token do bot do Telegram |
| `TELEGRAM_CHAT_ID` | vazio | ID ou `@canal` do destino |

### Discord

Crie um webhook no canal desejado e coloque a URL completa em
`DISCORD_WEBHOOK_URL`. O código só aceita HTTPS e caminhos oficiais de webhook
do Discord. Menções estão desativadas no payload para impedir `@everyone`,
menções de cargos e conteúdo semelhante vindo da rede.

### Telegram

Configure `TELEGRAM_BOT_TOKEN` e `TELEGRAM_CHAT_ID`. O endpoint é construído
internamente usando apenas `https://api.telegram.org`; não é possível trocar o
destino HTTP por uma URL arbitrária.

## Formato do evento

Cada tentativa válida de senha produz exatamente uma linha JSON:

```json
{
  "auth_method": "password",
  "client_version": "SSH-2.0-OpenSSH_9.6",
  "event_id": "0a7e...",
  "event_type": "ssh_auth_attempt",
  "outcome": "rejected",
  "password": "senha-tentada",
  "password_original_length": 13,
  "password_truncated": false,
  "source_ip": "203.0.113.10",
  "source_port": 49152,
  "timestamp_utc": "2026-07-29T21:00:00.000000Z",
  "username": "root",
  "username_original_length": 4,
  "username_truncated": false
}
```

Caracteres de controle, quebras de linha, escapes ANSI, controles bidirecionais
e dados não imprimíveis são transformados em sequências visíveis como `\x1b`
ou `\u202e`. O JSON ainda aplica seu próprio escape. Strings grandes são
truncadas com o comprimento original registrado.

## Medidas defensivas

- Porta padrão `2222`; nenhuma permissão privilegiada é necessária.
- Recusa explícita de execução como `root`.
- Uma rotina separada por conexão, com fila global limitada.
- Limites simultâneos e por minuto para cada IP.
- Timeouts de socket, handshake e autenticação.
- Somente o método `password` é anunciado.
- `AUTH_FAILED` é devolvido em toda tentativa.
- Nenhum canal SSH, shell, comando, SFTP ou túnel é permitido.
- Chave e log locais com modo `0600`; diretórios com modo `0700`.
- Log JSONL com escrita protegida por lock, `O_APPEND` e `O_NOFOLLOW`.
- Rotação de logs para impedir crescimento ilimitado.
- Alertas em fila limitada, fora da Thread de autenticação.
- HTTPS com validação de certificado, timeout e retentativas limitadas.
- Segredos de webhook e bot ficam somente em variáveis de ambiente.

## Testes

```bash
python -m unittest discover -s tests -v
python -m compileall -q ssh_honeypot tests
```

Os testes incluem uma conexão SSH real com Paramiko, verificação de
`AuthenticationException`, captura dos quatro campos exigidos e tentativa de
injeção por quebra de linha.

## Implantação segura

Rode o honeypot em uma máquina ou VM dedicada e sem dados pessoais. Não faça o
processo escutar diretamente na porta privilegiada 22. Se quiser receber
tráfego externo na porta 22, faça o redirecionamento no roteador, firewall ou
balanceador para a porta `2222` da máquina isolada; o processo Python continua
sem privilégios.

Se houver proxy, túnel ou NAT na frente do honeypot, o IP registrado será o
peer TCP visto pelo sistema. Este projeto não confia em cabeçalhos de origem
fornecidos pelo cliente.

Logs de senhas são dados sensíveis. Restrinja o acesso, defina retenção e não
publique `logs/`, `data/` ou `.env` no GitHub. Esses caminhos já estão no
`.gitignore`.

## Aviso

Use apenas em infraestrutura própria ou expressamente autorizada. Nenhum
software exposto à internet é literalmente “à prova de falhas”; este projeto
reduz a superfície de ataque, impõe limites de recursos e falha de forma
fechada, mas ainda deve ser atualizado, monitorado e isolado.

