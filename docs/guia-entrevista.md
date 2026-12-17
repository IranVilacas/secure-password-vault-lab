# Guia de entrevista — Secure Password Vault Lab

Como apresentar este projeto em 2 minutos e responder às perguntas
prováveis. Regra de ouro: seja honesto sobre o caráter educacional —
recrutador técnico valoriza quem sabe onde a própria solução termina.

## Pitch de 2 minutos

"É um cofre de senhas local em Python, só com a biblioteca padrão, que
fiz para estudar segurança defensiva. A senha mestra vira chave com
PBKDF2-HMAC-SHA256, salt aleatório e 600 mil iterações, seguindo a
OWASP. Da chave mestra derivo chaves separadas de cifragem e
autenticação e uso encrypt-then-MAC: um fluxo gerado por HMAC combinado
por XOR, com tag HMAC sobre cabeçalho, nonce e texto cifrado, verificada
em tempo constante antes de decifrar. Todas as entradas — inclusive
títulos e usuários — ficam num blob cifrado único. Tem CLI completa,
gerador de senhas e frases-senha com `secrets`, auditoria de força e de
reutilização, gravação atômica com permissão 0600 e 47 testes cobrindo
adulteração, senha errada e o fluxo inteiro. É um laboratório: em
produção eu usaria Argon2id e uma AEAD auditada, e deixei isso explícito
no README."

## Perguntas prováveis (e respostas curtas)

**Por que PBKDF2 e não Argon2id?**
Porque o objetivo era zero dependências e a stdlib não tem Argon2.
Compensai com 600 mil iterações (OWASP). Sei a limitação: PBKDF2 não é
memory-hard, então GPU/ASIC acelera muito; Argon2id é a escolha moderna.

**Por que encrypt-then-MAC e não MAC-then-encrypt?**
Autenticar o texto cifrado permite rejeitar dados adulterados antes de
decifrar, evitando oráculos de padding e trabalho com dados não
confiáveis. É o padrão das AEADs modernas.

**Por que separar chave de cifragem e de autenticação?**
Reutilizar a mesma chave em primitivas diferentes pode criar interações
inesperadas. Derivo subchaves com HMAC e rótulos distintos — separação
de domínio barata e clara.

**O que acontece se alguém adulterar o arquivo?**
A tag HMAC não confere e a abertura falha com erro genérico — o mesmo de
senha errada, para não dar oráculo ao atacante. Inclusive o cabeçalho é
autenticado: baixar as iterações gravadas também invalida a tag. Tem
teste para cada campo adulterado.

**Por que `secrets` e não `random` no gerador?**
`random` é um PRNG determinístico (Mersenne Twister): com saída
suficiente dá para prever o estado. `secrets` usa o CSPRNG do sistema
operacional. Também embaralho com Fisher-Yates via `randbelow` para a
posição das classes não ser previsível.

**Como você estima a força de uma senha?**
Duas coisas diferentes: para senha *gerada*, entropia é
comprimento × log2(alfabeto). Para senha *humana*, isso é um teto
otimista — por isso a auditoria é heurística: penaliza senhas comuns,
sequências, repetições, anos e classe única, e detecta reutilização
entre entradas. Ferramenta real seria o zxcvbn.

**E se esquecer a senha mestra?**
Perdeu o cofre — por desenho. Não há servidor nem chave de recuperação;
é o trade-off de criptografia de ponta a ponta/local. Backup do arquivo
e uma frase-senha memorizável mitigam.

**Quais são as fraquezas que você reconhece?**
Criptografia caseira sem auditoria, PBKDF2 não memory-hard, segredos em
strings Python sem zeragem confiável, sem proteção contra malware no
mesmo usuário, auditoria heurística pequena. Todas documentadas no
README e em `docs/arquitetura.md`, com o caminho de produção.

**Como você testou?**
47 testes `unittest`: round-trip em vários tamanhos, adulteração de cada
campo, senha errada, unicidade do gerador, CRUD/busca, troca de senha
mestra com salt novo, permissões 0600, ausência de texto claro no
arquivo e fluxo completo da CLI. CI em Python 3.10–3.13. Nos testes uso
poucas iterações de PBKDF2 para rodar rápido — o padrão de produção
continua 600 mil.

## O que demonstrar ao vivo (dados fictícios)

1. `python examples/demo.py` — cria, adiciona, audita e mostra a
   adulteração sendo rejeitada.
2. Abrir o `demo.vault.json` e mostrar que não há título nem senha em
   texto claro.
3. `python -m secure_vault generate --passphrase` e explicar bits/palavra.
4. Rodar a suíte de testes.
