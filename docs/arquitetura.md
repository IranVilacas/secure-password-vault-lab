# Arquitetura e decisões

## Modelo de ameaças (o que este laboratório protege — e o que não)

**Protege contra:** alguém que obtém o arquivo do cofre (backup vazado,
disco roubado, pasta sincronizada) e tenta ler as senhas offline. Sem a
senha mestra, o atacante só pode testar candidatos um a um, pagando o
custo do PBKDF2 (600 mil iterações) em cada tentativa — por isso a senha
mestra precisa ser longa (frase-senha) e única.

**Não protege contra:** malware rodando como o seu usuário, keylogger,
captura de tela, dump de memória com o cofre aberto, senha mestra fraca
ou reutilizada, nem contra você esquecer a senha mestra (sem recuperação).

## Fluxo de abertura

1. Lê o JSON e valida formato/versão/algoritmos.
2. Deriva a chave mestra: `PBKDF2-HMAC-SHA256(senha, salt, iterações)`.
3. Separa chaves: `HMAC(mestra, rótulo-cifragem)` e
   `HMAC(mestra, rótulo-autenticação)` — nunca use a mesma chave para
   cifrar e autenticar.
4. Recalcula a tag HMAC sobre cabeçalho ‖ nonce ‖ texto cifrado e compara
   com `hmac.compare_digest` (tempo constante, sem vazar por timing).
5. Só se a tag conferir, gera o fluxo `HMAC(chave, nonce ‖ contador)` e
   faz XOR com o texto cifrado, obtendo o JSON das entradas.

## Decisões e trade-offs

| Decisão | Por quê | Trade-off |
| --- | --- | --- |
| Blob único cifrado (metadados dentro) | Títulos/usuários também são sensíveis | Abrir o cofre decifra tudo; não há busca sem desbloquear |
| Cabeçalho como dado associado | Impede enfraquecer iterações/salt gravados | Qualquer mudança de parâmetro exige recifrar |
| Nonce aleatório a cada gravação | Reutilizar nonce com a mesma chave vaza XOR de textos | Arquivo muda inteiro a cada salvamento (sem diff útil) |
| Encrypt-then-MAC | Autenticar o texto cifrado permite rejeitar antes de decifrar | Construção caseira; produção pede AEAD auditada |
| PBKDF2 (stdlib) | Disponível sem dependências; OWASP: 600k p/ SHA-256 | Não é memory-hard; Argon2id seria o ideal |
| JSON + base64 | Legível, depurável, versionável (`version: 1`) | ~33% maior que binário; irrelevante neste tamanho |
| Gravação atômica + `0600` | Queda no meio não corrompe; outros usuários não leem | Não protege contra o próprio usuário/malware |
| Erro de autenticação genérico | Não revela se foi senha errada ou adulteração | Depurar um arquivo corrompido fica mais difícil |

## Formato do arquivo (v1)

```json
{
  "format": "secure-password-vault-lab",
  "version": 1,
  "kdf":    {"name": "PBKDF2-HMAC-SHA256", "iterations": 600000, "salt": "<b64>"},
  "cipher": {"name": "HMAC-SHA256-CTR-XOR + HMAC (encrypt-then-MAC)",
             "nonce": "<b64>", "tag": "<b64>"},
  "ciphertext": "<b64 do JSON das entradas cifrado>"
}
```

Campos de comprimento prefixado entram na tag para evitar ambiguidade
entre cabeçalho, nonce e texto cifrado.

## Evoluções naturais (para discutir, não implementadas)

- Argon2id + ChaCha20-Poly1305 via `cryptography`/`argon2-cffi`.
- Bloqueio automático por tempo e limpeza de memória (limitado em Python).
- Importação/exportação cifrada, backup versionado, TOTP (RFC 6238).
- Auditoria com zxcvbn e checagem de vazamento por k-anonimato
  (Have I Been Pwned, sem enviar a senha).
