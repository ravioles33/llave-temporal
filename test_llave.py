import unittest, llave

class T(unittest.TestCase):
    def setUp(self):
        self.db = llave.connect(":memory:")
        for k, d, v in [("peso", "2026-11-01", 80.1), ("peso", "2026-11-20", 79.4), ("comida", "2026-11-20", "pollo"), ("pasos", "2026-11-20", 8000)]:
            llave.add_record(self.db, k, d, v)

    def test_solo_lo_autorizado(self):
        _, tok = llave.create_grant(self.db, ["peso"], 1, "2026-11-10", None, now=1000)
        d = llave.view(self.db, tok, now=1100)
        self.assertEqual([(r["kind"], r["day"]) for r in d["records"]], [("peso", "2026-11-20")])

    def test_vence_a_la_hora(self):
        _, tok = llave.create_grant(self.db, ["peso"], 1, now=1000)
        self.assertIsNotNone(llave.view(self.db, tok, now=1000 + 3599))
        self.assertIsNone(llave.view(self.db, tok, now=1000 + 3601))

    def test_revocada_y_desconocida(self):
        gid, tok = llave.create_grant(self.db, ["peso"], 1, now=1000)
        llave.revoke(self.db, gid, now=1001)
        self.assertIsNone(llave.view(self.db, tok, now=1002))
        self.assertIsNone(llave.view(self.db, "inventado", now=1003))

    def test_el_token_no_se_guarda(self):
        _, tok = llave.create_grant(self.db, ["peso"], 1)
        self.assertEqual(self.db.execute("SELECT count(*) c FROM grants WHERE token_hash=?", (tok,)).fetchone()["c"], 0)

    def test_cada_acceso_queda_registrado(self):
        _, tok = llave.create_grant(self.db, ["peso"], 1, now=1000)
        llave.view(self.db, tok, "10.0.0.2", now=1001)
        llave.view(self.db, "mal", "10.0.0.3", now=1002)
        ev = [r["event"] for r in self.db.execute("SELECT event FROM audit ORDER BY seq")]
        self.assertEqual(ev, ["grant_created", "viewed", "view_denied_unknown"])
        self.assertEqual(llave.verify(self.db), (True, 3))

    def test_editar_el_registro_rompe_la_cadena(self):
        _, tok = llave.create_grant(self.db, ["peso"], 1, now=1000)
        llave.view(self.db, tok, "x", now=1001)
        self.db.execute("UPDATE audit SET detail='{}' WHERE seq=2")
        self.assertEqual(llave.verify(self.db), (False, 2))

    def test_borrar_un_evento_rompe_la_cadena(self):
        _, tok = llave.create_grant(self.db, ["peso"], 1, now=1000)
        llave.view(self.db, tok, now=1001); llave.view(self.db, tok, now=1002)
        self.db.execute("DELETE FROM audit WHERE seq=2")
        self.assertFalse(llave.verify(self.db)[0])

    def test_html_escapa(self):
        llave.add_record(self.db, "comida", "2026-11-21", "<script>x</script>")
        _, tok = llave.create_grant(self.db, ["comida"], 1)
        self.assertNotIn("<script>", llave.render(llave.view(self.db, tok)))

if __name__ == "__main__":
    unittest.main()
