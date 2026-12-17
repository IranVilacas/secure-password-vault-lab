"""Interface de linha de comando.

Exemplos (dados fictícios):

    python -m secure_vault --vault demo.vault.json init
    python -m secure_vault --vault demo.vault.json add "Site Exemplo" \
        --username usuario.exemplo --generate
    python -m secure_vault --vault demo.vault.json list
    python -m secure_vault --vault demo.vault.json show "Site Exemplo"
    python -m secure_vault generate --length 24
    python -m secure_vault audit --prompt

A senha mestra é pedida com ``getpass`` (sem eco no terminal). Para
automação/testes, ``--password-env NOME_DA_VARIAVEL`` lê de uma variável
de ambiente — conveniente, mas variáveis de ambiente podem vazar para
outros processos do mesmo usuário; prefira o prompt interativo.
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from .crypto import DEFAULT_ITERATIONS
from .errors import VaultError
from .generator import (
    generate_passphrase,
    generate_password,
    passphrase_entropy_bits,
    password_entropy_bits,
)
from .strength import audit_password
from .vault import Entry, Vault

DEFAULT_VAULT = "vault.json"


def _master_password(args: argparse.Namespace, *, confirm: bool = False) -> str:
    env_name = getattr(args, "password_env", None)
    if env_name:
        value = os.environ.get(env_name)
        if not value:
            raise VaultError(f"variável de ambiente {env_name} vazia ou ausente")
        return value
    password = getpass.getpass("Senha mestra: ")
    if confirm and password != getpass.getpass("Confirme a senha mestra: "):
        raise VaultError("as senhas não conferem")
    if not password:
        raise VaultError("a senha mestra não pode ser vazia")
    return password


def _open(args: argparse.Namespace) -> Vault:
    return Vault.open(args.vault, _master_password(args))


def _print_entry(entry: Entry, *, show_password: bool) -> None:
    print(f"Título:   {entry.title}")
    print(f"Usuário:  {entry.username or '-'}")
    print(f"Senha:    {entry.password if show_password else '********'}")
    print(f"URL:      {entry.url or '-'}")
    print(f"Tags:     {', '.join(entry.tags) or '-'}")
    if entry.notes:
        print(f"Notas:    {entry.notes}")
    print(f"Criada:   {entry.created_at}  Atualizada: {entry.updated_at}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secure-vault",
        description="Cofre de senhas local educacional (não use senhas reais).",
    )
    parser.add_argument("--vault", default=DEFAULT_VAULT, help="arquivo do cofre")
    parser.add_argument(
        "--password-env",
        metavar="VAR",
        help="lê a senha mestra desta variável de ambiente (automação)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="cria um cofre novo")
    p.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    p.add_argument("--force", action="store_true", help="sobrescreve se existir")

    p = sub.add_parser("add", help="adiciona uma entrada")
    p.add_argument("title")
    p.add_argument("--username", default="")
    p.add_argument("--url", default="")
    p.add_argument("--notes", default="")
    p.add_argument("--tags", default="", help="tags separadas por vírgula")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--generate", action="store_true", help="gera a senha")
    group.add_argument(
        "--password-env-entry",
        metavar="VAR",
        help="lê a senha da entrada desta variável de ambiente",
    )
    p.add_argument("--length", type=int, default=20, help="tamanho se --generate")

    sub.add_parser("list", help="lista entradas (sem senhas)")

    p = sub.add_parser("search", help="busca por título/usuário/URL/tag")
    p.add_argument("term")

    p = sub.add_parser("show", help="mostra uma entrada, incluindo a senha")
    p.add_argument("title")

    p = sub.add_parser("remove", help="remove uma entrada")
    p.add_argument("title")

    p = sub.add_parser("generate", help="gera uma senha ou frase-senha")
    p.add_argument("--length", type=int, default=20)
    p.add_argument("--no-symbols", action="store_true")
    p.add_argument("--exclude-ambiguous", action="store_true")
    p.add_argument("--passphrase", action="store_true")
    p.add_argument("--words", type=int, default=6)

    p = sub.add_parser("audit", help="audita uma senha ou o cofre inteiro")
    p.add_argument("--vault-audit", action="store_true", help="audita o cofre")
    p.add_argument(
        "--password-env-entry", metavar="VAR", help="senha a auditar via ambiente"
    )

    sub.add_parser("change-master", help="troca a senha mestra")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "generate":
            if args.passphrase:
                phrase = generate_passphrase(args.words)
                print(phrase)
                print(
                    f"# ~{passphrase_entropy_bits(args.words):.0f} bits "
                    f"({args.words} palavras)",
                    file=sys.stderr,
                )
            else:
                password = generate_password(
                    args.length,
                    symbols=not args.no_symbols,
                    exclude_ambiguous=args.exclude_ambiguous,
                )
                print(password)
                print(
                    f"# ~{password_entropy_bits(password):.0f} bits estimados",
                    file=sys.stderr,
                )
            return 0

        if args.command == "audit" and not args.vault_audit:
            if args.password_env_entry:
                candidate = os.environ.get(args.password_env_entry, "")
            else:
                candidate = getpass.getpass("Senha para auditar: ")
            report = audit_password(candidate)
            print(f"Nota: {report.score}/4 ({report.label})")
            print(f"Entropia teórica máxima: {report.entropy_bits} bits")
            for tip in report.feedback:
                print(f"- {tip}")
            return 0

        if args.command == "init":
            password = _master_password(args, confirm=True)
            report = audit_password(password)
            if report.score < 2:
                print(
                    f"Aviso: senha mestra {report.label} "
                    f"({report.score}/4). Considere uma frase-senha longa.",
                    file=sys.stderr,
                )
            Vault.create(
                args.vault, password, iterations=args.iterations, overwrite=args.force
            )
            print(f"Cofre criado em {args.vault}")
            return 0

        vault = _open(args)

        if args.command == "add":
            if args.generate:
                entry_password = generate_password(args.length)
            elif args.password_env_entry:
                entry_password = os.environ.get(args.password_env_entry, "")
                if not entry_password:
                    raise VaultError(
                        f"variável {args.password_env_entry} vazia ou ausente"
                    )
            else:
                entry_password = getpass.getpass("Senha da entrada: ")
            entry = vault.add_entry(
                Entry(
                    title=args.title,
                    username=args.username,
                    password=entry_password,
                    url=args.url,
                    notes=args.notes,
                    tags=[t for t in args.tags.split(",") if t.strip()],
                )
            )
            print(f"Entrada {entry.title!r} adicionada.")
        elif args.command == "list":
            entries = vault.list_entries()
            if not entries:
                print("Cofre vazio.")
            for entry in entries:
                print(f"- {entry.title}  ({entry.username or 'sem usuário'})")
        elif args.command == "search":
            results = vault.search(args.term)
            if not results:
                print("Nenhuma entrada encontrada.")
            for entry in results:
                print(f"- {entry.title}  ({entry.username or 'sem usuário'})")
        elif args.command == "show":
            _print_entry(vault.get_entry(args.title), show_password=True)
        elif args.command == "remove":
            removed = vault.remove_entry(args.title)
            print(f"Entrada {removed.title!r} removida.")
        elif args.command == "audit":  # --vault-audit
            for entry, report in vault.audit():
                print(f"- {entry.title}: {report.score}/4 ({report.label})")
                for tip in report.feedback:
                    print(f"    - {tip}")
        elif args.command == "change-master":
            if args.password_env:
                raise VaultError(
                    "troque a senha mestra interativamente (sem --password-env)"
                )
            new_password = getpass.getpass("Nova senha mestra: ")
            if not new_password or new_password != getpass.getpass(
                "Confirme a nova senha mestra: "
            ):
                raise VaultError("as senhas não conferem ou estão vazias")
            vault.change_master_password(new_password)
            print("Senha mestra alterada; cofre recifrado com salt novo.")
        else:  # pragma: no cover - argparse já restringe os comandos
            raise VaultError(f"comando desconhecido: {args.command}")
        return 0
    except (VaultError, ValueError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
