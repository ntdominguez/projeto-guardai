import os
import sqlite3
import tempfile
import unittest

from agent.app import fazer_login, gerar_hash_senha


class FazerLoginTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.previous_dir = os.getcwd()
        os.chdir(self.temp_dir.name)

        with sqlite3.connect("banco_de_dados.db") as conexao:
            conexao.execute(
                "CREATE TABLE usuarios (username TEXT, senha TEXT)"
            )
            conexao.execute(
                "INSERT INTO usuarios (username, senha) VALUES (?, ?)",
                ("d'angelo", gerar_hash_senha("senha-correta")),
            )

    def tearDown(self):
        os.chdir(self.previous_dir)
        self.temp_dir.cleanup()

    def test_login_aceita_usuario_com_apostrofo(self):
        self.assertEqual(
            fazer_login("d'angelo", "senha-correta"),
            "Acesso Permitido!",
        )

    def test_login_nega_senha_incorreta(self):
        self.assertEqual(
            fazer_login("d'angelo", "senha-incorreta"),
            "Acesso Negado.",
        )


if __name__ == "__main__":
    unittest.main()
