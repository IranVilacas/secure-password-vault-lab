# Segurança

Este é um **laboratório educacional**: a criptografia é construída à mão
com a biblioteca padrão para demonstrar conceitos (PBKDF2, separação de
chaves, encrypt-then-MAC) e **não passou por auditoria**. Não guarde
senhas reais neste cofre; para uso de verdade, prefira um gerenciador de
senhas auditado e bibliotecas criptográficas consagradas (Argon2id +
AES-GCM/ChaCha20-Poly1305).

## Modelo de ameaças resumido

- Protege o arquivo do cofre em repouso contra leitura offline sem a
  senha mestra (custo por tentativa = PBKDF2 com 600 mil iterações).
- Não protege contra malware no mesmo usuário, keyloggers, captura de
  tela, dump de memória com o cofre aberto ou senha mestra fraca/reutilizada.
- Sem recuperação de senha mestra, por desenho.

Detalhes em [docs/arquitetura.md](docs/arquitetura.md).

## Reportando um problema

Se encontrar uma falha neste código de estudo, abra uma issue descrevendo
o problema **sem incluir nenhuma senha ou dado real** — use apenas dados
fictícios na reprodução.
