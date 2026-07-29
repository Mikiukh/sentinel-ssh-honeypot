# Política de segurança

## Princípios do projeto

O SentinelSSH não autentica usuários, não oferece shell e não executa nenhuma
entrada recebida. Dados externos só podem seguir para logs JSON sanitizados ou
para payloads HTTPS estruturados.

## Relato responsável

Não abra uma issue pública contendo tokens, URLs completas de webhook, chaves
privadas, senhas capturadas ou IPs reais. Revogue imediatamente qualquer token
exposto e remova o arquivo do histórico Git antes de publicar.

## Operação

- Execute com usuário dedicado e sem privilégios.
- Use uma VM ou host isolado.
- Mantenha Python, Paramiko e o sistema operacional atualizados.
- Restrinja leitura dos logs.
- Monitore espaço em disco e falhas recorrentes de alerta.

