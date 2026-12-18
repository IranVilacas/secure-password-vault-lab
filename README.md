# Secure Password Vault Lab

> 🇧🇷 Português · [🇬🇧 English](README.en.md)

Cofre de senhas **local e educacional** em Python, usando **apenas a
biblioteca padrão** — sem dependências externas. Projeto de estudo e
portfólio para demonstrar, na prática, como um gerenciador de senhas
protege dados em repouso: derivação de chave lenta, cifragem autenticada,
geração segura de senhas e auditoria de força/reutilização.

> ⚠️ **Uso educacional.** Não guarde senhas reais aqui. A criptografia é
> construída à mão para fins didáticos (veja as limitações abaixo); para
> uso de verdade, prefira um gerenciador de senhas auditado e bibliotecas
> criptográficas consagradas. Todos os exemplos usam dados fictícios.

## O que ele faz

- **Cofre cifrado em arquivo JSON**: títulos, usuários, senhas, URLs,
  notas e tags ficam dentro de um único blob cifrado — por fora só há os
  parâmetros públicos do KDF.
- **Senha mestra → chave** com PBKDF2-HMAC-SHA256, salt aleatório de
  16 bytes e 600.000 iterações (recomendação OWASP para PBKDF2-SHA256).
- **Separação de chaves**: da chave mestra derivam-se chaves distintas de
  cifragem e de autenticação (HMAC com rótulos diferentes).
- **Cifragem autenticada (encrypt-then-MAC)**: fluxo XOR gerado por
  HMAC-SHA256(chave, nonce ‖ contador) + tag HMAC sobre
  cabeçalho ‖ nonce ‖ texto cifrado, verificada com
  `hmac.compare_digest` **antes** de decifrar. Adulterar qualquer byte —
  inclusive enfraquecer as iterações gravadas — faz a abertura falhar com
  uma mensagem genérica (senha errada e adulteração são indistinguíveis).
- **Gerador de senhas** com `secrets` (CSPRNG do SO): comprimento e
  classes configuráveis, garantia de um caractere por classe, opção de
  excluir caracteres ambíguos (`Il1O0`) e estimativa de entropia.
- **Frases-senha** (passphrases) a partir de uma lista de palavras em
  português, com estimativa de bits por palavra.
- **Auditoria de força** heurística (nota 0–4): comprimento, classes,
  senhas comuns, sequências (`abcd`, `qwerty`), repetições e anos.
- **Auditoria do cofre**: nota de cada entrada + detecção de senha
  reutilizada em mais de uma entrada.
- **CLI completa**: `init`, `add`, `list`, `search`, `show`, `remove`,
  `generate`, `audit`, `change-master`. Senha mestra via `getpass`
  (sem eco no terminal).
- **Persistência atômica** (arquivo temporário + `fsync` + `os.replace`)
  e permissão `0600` onde o sistema suporta.

## Como rodar

Requer Python 3.10+. Nada para instalar.

```bash
# 1) criar o cofre (pede a senha mestra, sem mostrar no terminal)
python -m secure_vault --vault demo.vault.json init

# 2) adicionar uma entrada com senha gerada (dados fictícios!)
python -m secure_vault --vault demo.vault.json add "Site Exemplo" \
    --username usuario.exemplo --url https://exemplo.invalid \
    --tags demo,teste --generate

# 3) listar (sem mostrar senhas), buscar e ver uma entrada
python -m secure_vault --vault demo.vault.json list
python -m secure_vault --vault demo.vault.json search demo
python -m secure_vault --vault demo.vault.json show "Site Exemplo"

# 4) auditar o cofre inteiro (força + reutilização)
python -m secure_vault --vault demo.vault.json audit --vault-audit

# 5) gerar senha/frase-senha e auditar uma candidata, sem cofre
python -m secure_vault generate --length 24
python -m secure_vault generate --passphrase --words 6
python -m secure_vault audit
```

Demo programática completa (cria um cofre temporário com dados fictícios,
adiciona, audita, adultera e mostra a rejeição):

```bash
python examples/demo.py
```

## Testes

```bash
python -m unittest discover -s tests -v
```

47 testes cobrem: round-trip e adulteração (texto cifrado, tag, nonce,
cabeçalho/KDF), senha errada, separação de chaves, gerador (classes,
ambíguos, unicidade), frases-senha, auditoria (comuns, sequências,
reutilização), CRUD/busca, troca de senha mestra com salt novo,
permissões do arquivo, ausência de texto claro no arquivo e fluxo
completo da CLI. O CI (`.github/workflows/ci.yml`) roda a suíte em
Python 3.10–3.13.

## Estrutura

```
secure_vault/
  crypto.py     PBKDF2, separação de chaves, encrypt-then-MAC (educacional)
  vault.py      formato do arquivo, entradas, persistência atômica
  generator.py  gerador de senhas/frases-senha com `secrets`
  strength.py   auditoria heurística de força (0–4)
  cli.py        interface de linha de comando (argparse + getpass)
  errors.py     exceções com mensagens genéricas de autenticação
tests/          suíte unittest (crypto, gerador/força, cofre, CLI)
docs/
  arquitetura.md      decisões, formato e modelo de ameaças
  guia-entrevista.md  como explicar este projeto numa entrevista
examples/demo.py
```

## Limitações (de propósito, para estudar)

- **Criptografia caseira**: o fluxo HMAC-CTR + XOR + HMAC demonstra os
  conceitos de uma AEAD, mas não passou por auditoria. Em produção:
  Argon2id para a senha mestra e AES-GCM/ChaCha20-Poly1305 via biblioteca
  auditada (ex.: `cryptography`), nunca "role a sua".
- **PBKDF2 não é memory-hard**: GPUs/ASICs o aceleram mais do que
  Argon2id/scrypt. As 600 mil iterações seguem a OWASP, mas a escolha
  moderna seria Argon2id.
- **Sem proteção em memória**: a senha mestra e as entradas abertas vivem
  em strings Python (imutáveis, sem zeragem confiável). Malware no mesmo
  usuário, keyloggers e dump de memória estão fora do modelo de ameaças.
- **Sem sincronização, backup, TOTP, preenchimento automático nem
  compartilhamento** — é um laboratório local de um arquivo só.
- **Auditoria heurística**: a nota 0–4 é uma orientação; ferramentas
  reais (zxcvbn) usam dicionários e modelos de ataque muito maiores.
- Esquecer a senha mestra = perder o cofre. Não há recuperação — por
  desenho, ninguém além de você tem a chave.

## Licença

MIT — veja [LICENSE](LICENSE).

---
<!-- marca-iran-vilacas -->
### ✦ Marca do autor

<p align="center"><img src="https://raw.githubusercontent.com/IranVilacas/IranVilacas/main/assets/marca-iran.jpg" alt="Marca de Iran Vilacas" width="420"></p>

**Iran Vilacas** — Analista de Desenvolvimento Jr. | Sistemas de Informação  
[GitHub](https://github.com/IranVilacas) · [LinkedIn](https://www.linkedin.com/in/iran-vilacas-0ba99320a/) · Rio das Ostras/RJ, Brasil

> Construído com curiosidade, código e persistência. — **Iran Vilacas**
