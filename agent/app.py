import hashlib
import hmac
import secrets
import sqlite3


_ITERACOES_PBKDF2 = 600_000
_MIN_ITERACOES_PBKDF2 = 100_000
_MAX_ITERACOES_PBKDF2 = 2_000_000


def gerar_hash_senha(senha):
    """Gera um hash PBKDF2 com salt aleatório para persistir no banco."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, _ITERACOES_PBKDF2
    )
    return f"pbkdf2_sha256${_ITERACOES_PBKDF2}${salt.hex()}${digest.hex()}"


def _verificar_senha(senha, senha_armazenada):
    try:
        algoritmo, iteracoes_texto, salt_hex, digest_esperado_hex = (
            senha_armazenada.split("$", 3)
        )
        iteracoes = int(iteracoes_texto)
        salt = bytes.fromhex(salt_hex)
        digest_esperado = bytes.fromhex(digest_esperado_hex)
    except (AttributeError, TypeError, ValueError):
        return False

    if (
        algoritmo != "pbkdf2_sha256"
        or not _MIN_ITERACOES_PBKDF2 <= iteracoes <= _MAX_ITERACOES_PBKDF2
        or len(salt) != 16
        or len(digest_esperado) != 32
    ):
        return False

    digest_calculado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), salt, iteracoes
    )
    return hmac.compare_digest(digest_calculado, digest_esperado)


def fazer_login(usuario, senha):
    conexao = sqlite3.connect("banco_de_dados.db")
    try:
        cursor = conexao.cursor()
        cursor.execute(
            "SELECT senha FROM usuarios WHERE username = ? LIMIT 1",
            (usuario,),
        )
        resultado = cursor.fetchone()
    finally:
        conexao.close()

    if resultado and _verificar_senha(senha, resultado[0]):
        return "Acesso Permitido!"
    return "Acesso Negado."