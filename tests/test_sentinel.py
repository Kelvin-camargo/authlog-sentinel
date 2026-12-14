import json
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from authlog_sentinel.detector import Config, detect  # noqa: E402
from authlog_sentinel.parser import (ACCEPTED, FAILED, INVALID_PROBE,  # noqa: E402
                                     INVALID_USER, ParseStats, parse_line, parse_lines)

T0 = datetime(2026, 3, 3, 8, 0, 0, tzinfo=timezone.utc)


def line(dt, msg, prog="sshd"):
    stamp = dt.strftime("%b ") + f"{dt.day:>2}" + dt.strftime(" %H:%M:%S")
    return f"{stamp} host {prog}[1]: {msg}"


def fails(ip, n, step=5, user="root", start=T0):
    return [line(start + timedelta(seconds=step * i),
                 f"Failed password for {user} from {ip} port {1000 + i} ssh2") for i in range(n)]


def run(lines, **kw):
    return detect(parse_lines(lines, year=2026), Config(**kw))


class TestParser(unittest.TestCase):
    def test_failed_password(self):
        e = parse_line(line(T0, "Failed password for root from 203.0.113.1 port 22 ssh2"), year=2026)
        self.assertEqual((e.kind, e.user, e.ip), (FAILED, "root", "203.0.113.1"))
        self.assertEqual(e.ts, T0)

    def test_failed_invalid_user(self):
        e = parse_line(line(T0, "Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"), year=2026)
        self.assertEqual((e.kind, e.user), (INVALID_USER, "admin"))

    def test_invalid_probe(self):
        e = parse_line(line(T0, "Invalid user oracle from 1.2.3.4 port 5555"), year=2026)
        self.assertEqual((e.kind, e.user), (INVALID_PROBE, "oracle"))

    def test_preauth_close_e_sondagem(self):
        e = parse_line(line(T0, "Connection closed by authenticating user root 1.2.3.4 port 5 [preauth]"), year=2026)
        self.assertEqual((e.kind, e.user, e.ip), (INVALID_PROBE, "root", "1.2.3.4"))
        e = parse_line(line(T0, "Disconnected from invalid user git 1.2.3.4 port 5 [preauth]"), year=2026)
        self.assertEqual((e.kind, e.user), (INVALID_PROBE, "git"))

    def test_accepted_publickey(self):
        e = parse_line(line(T0, "Accepted publickey for bob from 10.0.0.2 port 22 ssh2: ED25519 SHA256:x"), year=2026)
        self.assertEqual((e.kind, e.user), (ACCEPTED, "bob"))

    def test_ipv6(self):
        e = parse_line(line(T0, "Failed password for root from 2001:db8::1 port 22 ssh2"), year=2026)
        self.assertEqual(e.ip, "2001:db8::1")

    def test_iso_timestamp(self):
        e = parse_line("2026-03-03T08:00:00.123456-03:00 host sshd[9]: "
                       "Failed password for root from 1.2.3.4 port 22 ssh2")
        self.assertEqual(e.ts.utcoffset(), timedelta(hours=-3))

    def test_sshd_session_process_name(self):
        e = parse_line(line(T0, "Failed password for root from 1.2.3.4 port 22 ssh2", prog="sshd-session"), year=2026)
        self.assertIsNotNone(e)

    def test_ignored_lines(self):
        for raw in [line(T0, "session opened for user root", prog="CRON"),
                    line(T0, "Server listening on 0.0.0.0 port 22."),
                    "linha corrompida sem data",
                    line(T0, "Failed password for root from 999.1.1.1 port 22 ssh2")]:
            self.assertIsNone(parse_line(raw, year=2026), raw)

    def test_virada_de_ano(self):
        dez = datetime(2025, 12, 31, 23, 59, 50, tzinfo=timezone.utc)
        jan = datetime(2026, 1, 1, 0, 0, 5, tzinfo=timezone.utc)
        evs = list(parse_lines([line(dez, "Failed password for a from 1.1.1.1 port 1 ssh2"),
                                line(jan, "Failed password for a from 1.1.1.1 port 2 ssh2")], year=2025))
        self.assertEqual([e.ts.year for e in evs], [2025, 2026])

    def test_stats(self):
        st = ParseStats()
        list(parse_lines(fails("1.1.1.1", 3) + ["lixo"], year=2026, stats=st))
        self.assertEqual((st.total, st.parsed, st.ignored), (4, 3, 1))


class TestDetector(unittest.TestCase):
    def test_brute_force_no_limiar(self):
        al = run(fails("203.0.113.1", 10))
        self.assertEqual([a.rule for a in al], ["BRUTE_FORCE"])
        self.assertEqual(al[0].count, 10)

    def test_abaixo_do_limiar_nao_alerta(self):
        self.assertEqual(run(fails("203.0.113.1", 9)), [])

    def test_atacante_lento_fora_da_janela(self):
        self.assertEqual(run(fails("203.0.113.1", 20, step=60), window=300), [])

    def test_episodio_agrega_eventos_seguintes(self):
        al = run(fails("203.0.113.1", 25))
        self.assertEqual(len(al), 1)
        self.assertEqual(al[0].count, 25)

    def test_novo_episodio_apos_silencio(self):
        lines = fails("203.0.113.1", 10) + fails("203.0.113.1", 10, start=T0 + timedelta(hours=1))
        self.assertEqual([a.rule for a in run(lines)], ["BRUTE_FORCE", "BRUTE_FORCE"])

    def test_spray_sem_contagem_dupla(self):
        lines = []
        for i, u in enumerate(["a", "b", "c", "d", "e", "f"]):
            t = T0 + timedelta(seconds=10 * i)
            lines.append(line(t, f"Invalid user {u} from 198.51.100.7 port {i}"))
            lines.append(line(t, f"Failed password for invalid user {u} from 198.51.100.7 port {i} ssh2"))
        rules = [a.rule for a in run(lines)]
        # 6 tentativas reais < 10: nao e forca bruta, mas e spraying
        self.assertEqual(rules, ["SPRAY"])

    def test_compromise(self):
        lines = fails("192.0.2.44", 5, user="deploy") + [
            line(T0 + timedelta(seconds=40), "Accepted password for deploy from 192.0.2.44 port 9 ssh2")]
        al = run(lines)
        self.assertEqual(al[0].rule, "COMPROMISE")
        self.assertEqual(al[0].severity, "critical")

    def test_login_legitimo_com_erro_de_digitacao(self):
        lines = fails("10.0.0.20", 1, user="alice") + [
            line(T0 + timedelta(seconds=8), "Accepted password for alice from 10.0.0.20 port 9 ssh2")]
        self.assertEqual(run(lines), [])

    def test_root_login(self):
        al = run([line(T0, "Accepted password for root from 10.0.0.5 port 9 ssh2")])
        self.assertEqual([(a.rule, a.severity) for a in al], [("ROOT_LOGIN", "high")])

    def test_allowlist(self):
        self.assertEqual(run(fails("10.9.9.9", 30), allowlist=frozenset({"10.9.9.9"})), [])

    def test_ips_independentes(self):
        lines = fails("1.1.1.1", 5) + fails("2.2.2.2", 5)
        self.assertEqual(run(lines), [])

    def test_config_invalida(self):
        with self.assertRaises(ValueError):
            run([], window=0)


class TestCLI(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, "-m", "authlog_sentinel", *args],
                              cwd=ROOT, capture_output=True, text=True)

    def test_exemplo_reproduz_saida_esperada(self):
        r = self.cli("examples/auth.log", "--year", "2026", "--format", "json")
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        exp = json.loads((ROOT / "expected" / "auth_alerts.json").read_text(encoding="utf-8"))
        self.assertEqual(got, exp)

    def test_fail_on_critical(self):
        r = self.cli("examples/auth.log", "--year", "2026", "--fail-on", "critical")
        self.assertEqual(r.returncode, 2)

    def test_arquivo_inexistente(self):
        r = self.cli("nao_existe.log")
        self.assertEqual(r.returncode, 1)
        self.assertIn("nao foi possivel ler", r.stderr)

    def test_csv(self):
        r = self.cli("examples/auth.log", "--year", "2026", "--format", "csv")
        self.assertEqual(len(r.stdout.strip().splitlines()), 1 + 5)


if __name__ == "__main__":
    unittest.main()
