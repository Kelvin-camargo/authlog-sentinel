"""Regras de deteccao sobre eventos de autenticacao SSH.

Quatro regras, todas por endereco IP de origem e com janela deslizante de
``window`` segundos:

BRUTE_FORCE   >= ``bf_threshold`` falhas de autenticacao (linhas "Failed ...")
              dentro da janela.
SPRAY         >= ``spray_users`` usuarios distintos tentados dentro da janela
              (password spraying / enumeracao de usuarios). Conta tanto as
              falhas quanto as linhas "Invalid user".
COMPROMISE    login ACEITO vindo de um IP que teve >= ``compromise_failures``
              falhas na janela anterior ao login (possivel invasao).
ROOT_LOGIN    login ACEITO como root (configuracao insegura, PermitRootLogin).

Episodios: depois que uma regra dispara para um IP, os eventos seguintes do
mesmo IP que chegam a ate ``window`` segundos do ultimo evento do episodio
sao incorporados ao MESMO alerta (atualizando ``count``, ``users`` e
``last_seen``). Um novo alerta so e aberto se o IP ficar mais de ``window``
segundos em silencio e voltar a atingir o limiar.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Iterable, Optional

from .parser import ACCEPTED, FAILED, INVALID_PROBE, INVALID_USER, AuthEvent

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_USERS_LISTED = 20


@dataclass
class Config:
    window: int = 300              # segundos
    bf_threshold: int = 10
    spray_users: int = 5
    compromise_failures: int = 5
    allowlist: frozenset = frozenset()

    def validate(self) -> None:
        for name in ("window", "bf_threshold", "spray_users", "compromise_failures"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} deve ser >= 1")


@dataclass
class Alert:
    rule: str
    severity: str
    ip: str
    first_seen: str
    last_seen: str
    count: int
    users: list = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class _Episode:
    alert: Alert
    last_ts: datetime
    users: set


def _within(a: datetime, b: datetime, window: int) -> bool:
    return (b - a).total_seconds() <= window


def detect(events: Iterable[AuthEvent], cfg: Config) -> list[Alert]:
    cfg.validate()
    evs = sorted((e for e in events if e.ip not in cfg.allowlist),
                 key=lambda e: (e.ts, e.line_no))
    alerts: list[Alert] = []
    fails: dict[str, deque] = defaultdict(deque)    # ip -> falhas na janela
    tried: dict[str, deque] = defaultdict(deque)    # ip -> tentativas (falhas + probes)
    open_ep: dict[tuple, _Episode] = {}             # (regra, ip) -> episodio aberto
    comp_done: set = set()
    root_done: set = set()

    def extend_or_open(rule: str, e: AuthEvent, fired: bool, first: AuthEvent,
                       users_now: set, count_now: int, detail_fmt: str) -> None:
        key = (rule, e.ip)
        ep: Optional[_Episode] = open_ep.get(key)
        if ep and _within(ep.last_ts, e.ts, cfg.window):
            # evento continua o episodio aberto
            ep.last_ts = e.ts
            ep.users |= users_now if rule == "SPRAY" else {e.user}
            ep.alert.count = len(ep.users) if rule == "SPRAY" else ep.alert.count + 1
            ep.alert.last_seen = e.ts.isoformat()
            ep.alert.users = sorted(ep.users)[:MAX_USERS_LISTED]
            ep.alert.detail = detail_fmt.format(n=ep.alert.count)
            return
        if not fired:
            return
        al = Alert(rule=rule, severity="medium", ip=e.ip,
                   first_seen=first.ts.isoformat(), last_seen=e.ts.isoformat(),
                   count=count_now, users=sorted(users_now)[:MAX_USERS_LISTED],
                   detail=detail_fmt.format(n=count_now))
        alerts.append(al)
        open_ep[key] = _Episode(alert=al, last_ts=e.ts, users=set(users_now))

    for i, e in enumerate(evs, start=1):
        if i % 50_000 == 0:
            # libera memoria de IPs sem atividade recente (sem afetar o resultado:
            # tudo fora da janela seria descartado de qualquer forma)
            for d in (fails, tried):
                for ip in [ip for ip, q in d.items() if not q or not _within(q[-1].ts, e.ts, cfg.window)]:
                    del d[ip]
        fq, tq = fails[e.ip], tried[e.ip]
        for q in (fq, tq):
            while q and not _within(q[0].ts, e.ts, cfg.window):
                q.popleft()

        if e.kind in (FAILED, INVALID_USER, INVALID_PROBE):
            tq.append(e)
            distinct = {x.user for x in tq}
            extend_or_open("SPRAY", e, len(distinct) >= cfg.spray_users, tq[0], distinct,
                           len(distinct), "{n} usuarios distintos tentados")
        if e.kind in (FAILED, INVALID_USER):
            fq.append(e)
            extend_or_open("BRUTE_FORCE", e, len(fq) >= cfg.bf_threshold, fq[0],
                           {x.user for x in fq}, len(fq), "{n} falhas de autenticacao")

        elif e.kind == ACCEPTED:
            if len(fq) >= cfg.compromise_failures and (e.ip, e.user) not in comp_done:
                comp_done.add((e.ip, e.user))
                alerts.append(Alert(
                    rule="COMPROMISE", severity="critical", ip=e.ip,
                    first_seen=fq[0].ts.isoformat(), last_seen=e.ts.isoformat(),
                    count=len(fq), users=[e.user],
                    detail=(f"login aceito para '{e.user}' apos {len(fq)} falhas "
                            f"em <= {cfg.window}s")))
            if e.user == "root" and e.ip not in root_done:
                root_done.add(e.ip)
                alerts.append(Alert(
                    rule="ROOT_LOGIN", severity="high", ip=e.ip,
                    first_seen=e.ts.isoformat(), last_seen=e.ts.isoformat(),
                    count=1, users=["root"], detail="login direto como root aceito"))

    alerts.sort(key=lambda a: (-SEVERITY_ORDER[a.severity], a.first_seen, a.ip, a.rule))
    return alerts


def max_severity(alerts: list[Alert]) -> int:
    return max((SEVERITY_ORDER[a.severity] for a in alerts), default=0)
