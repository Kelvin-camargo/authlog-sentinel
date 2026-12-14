"""Leitura de linhas de log de autenticacao do OpenSSH (auth.log / secure).

Formatos de data aceitos:
  * syslog classico (RFC 3164): "Mar  3 14:02:11 host sshd[123]: ..."
    (sem ano: o ano vem do parametro ``year``);
  * ISO 8601 do rsyslog/journald: "2026-03-03T14:02:11.123456-03:00 host sshd[123]: ..."

Somente eventos do sshd sao considerados. Linhas que nao casam com nenhum
padrao conhecido sao ignoradas e contadas em ``ParseStats.ignored``.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Iterator, Optional

# Tipos de evento normalizados
FAILED = "failed"          # senha/chave recusada para usuario existente
INVALID_USER = "invalid"   # senha recusada para usuario inexistente
INVALID_PROBE = "probe"    # linha "Invalid user X from IP" (pre-autenticacao);
                           # NAO conta como falha, para nao contar a mesma
                           # tentativa duas vezes
ACCEPTED = "accepted"      # login bem-sucedido

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}

_SYSLOG_TS = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<rest>.*)$")
_ISO_TS = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<rest>.*)$")
_SSHD = re.compile(r"^sshd(?:-session)?\[\d+\]:\s+(?P<msg>.*)$")

_IP = r"(?P<ip>[0-9A-Fa-f:.]+)"
_PATTERNS = [
    # "Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
    (INVALID_USER, re.compile(
        r"^Failed (?:password|publickey|keyboard-interactive/pam) for invalid user "
        r"(?P<user>.*?) from " + _IP + r" port \d+")),
    # "Invalid user admin from 1.2.3.4 port 22"
    (INVALID_PROBE, re.compile(r"^Invalid user (?P<user>.*?) from " + _IP + r"(?: port \d+)?$")),
    # "Connection closed by authenticating user root 1.2.3.4 port 22 [preauth]"
    # (comum em servidores so com chave: o atacante desiste antes do "Failed").
    # Conta como sondagem (usuario tentado), nao como falha, para nao contar
    # duas vezes quando o servidor tambem registra "Failed password".
    (INVALID_PROBE, re.compile(
        r"^(?:Connection closed by|Disconnected from) (?:authenticating|invalid) user "
        r"(?P<user>.*?) " + _IP + r" port \d+ \[preauth\]$")),
    # "Failed password for root from 1.2.3.4 port 22 ssh2"
    (FAILED, re.compile(
        r"^Failed (?:password|publickey|keyboard-interactive/pam) for "
        r"(?P<user>\S+) from " + _IP + r" port \d+")),
    # "Accepted password for alice from 1.2.3.4 port 22 ssh2"
    (ACCEPTED, re.compile(
        r"^Accepted (?:password|publickey|keyboard-interactive/pam) for "
        r"(?P<user>\S+) from " + _IP + r" port \d+")),
]


@dataclass(frozen=True)
class AuthEvent:
    ts: datetime
    kind: str
    user: str
    ip: str
    host: str
    line_no: int


@dataclass
class ParseStats:
    total: int = 0
    parsed: int = 0
    ignored: int = 0
    by_kind: dict = field(default_factory=dict)


def _parse_ts(line: str, year: int, tz) -> Optional[tuple[datetime, str, str]]:
    m = _ISO_TS.match(line)
    if m:
        iso = m.group("iso").replace("Z", "+00:00")
        # Python 3.9 so aceita offset com ":" (ex.: -03:00); normaliza -0300
        iso = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", iso)
        # Python 3.9 so aceita fracao de 3 ou 6 digitos; normaliza para 6
        iso = re.sub(r"\.(\d+)", lambda f: "." + (f.group(1) + "000000")[:6], iso)
        ts = datetime.fromisoformat(iso)
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=tz)
        return ts, m.group("host"), m.group("rest")
    m = _SYSLOG_TS.match(line)
    if m and m.group("mon") in _MONTHS:
        hh, mm, ss = (int(x) for x in m.group("time").split(":"))
        ts = datetime(year, _MONTHS[m.group("mon")], int(m.group("day")), hh, mm, ss, tzinfo=tz)
        return ts, m.group("host"), m.group("rest")
    return None


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_line(line: str, line_no: int = 0, year: int = 1970, tz=timezone.utc) -> Optional[AuthEvent]:
    """Converte uma linha em AuthEvent, ou None se nao for evento sshd relevante."""
    head = _parse_ts(line.rstrip("\n"), year, tz)
    if head is None:
        return None
    ts, host, rest = head
    m = _SSHD.match(rest)
    if not m:
        return None
    msg = m.group("msg")
    for kind, pat in _PATTERNS:
        mm = pat.match(msg)
        if mm:
            ip = mm.group("ip")
            if not _valid_ip(ip):
                return None
            return AuthEvent(ts=ts, kind=kind, user=mm.group("user"), ip=ip,
                             host=host, line_no=line_no)
    return None


def parse_lines(lines: Iterable[str], year: int, tz=timezone.utc,
                stats: Optional[ParseStats] = None) -> Iterator[AuthEvent]:
    """Gera eventos em ordem de leitura e atualiza ``stats`` se fornecido.

    Logs syslog sem ano que atravessam a virada de ano (Dez -> Jan) sao
    tratados: quando o mes "volta" de 12 para 1, o ano e incrementado.
    """
    st = stats if stats is not None else ParseStats()
    cur_year = year
    last_month = None
    for i, line in enumerate(lines, start=1):
        st.total += 1
        sm = _SYSLOG_TS.match(line)
        if sm and sm.group("mon") in _MONTHS:
            mon = _MONTHS[sm.group("mon")]
            if last_month == 12 and mon == 1:
                cur_year += 1
            last_month = mon
        ev = parse_line(line, i, cur_year, tz)
        if ev is None:
            st.ignored += 1
            continue
        st.parsed += 1
        st.by_kind[ev.kind] = st.by_kind.get(ev.kind, 0) + 1
        yield ev
