#!/usr/bin/env python3
"""Spiegelt Authentik-Gruppen in Gruppen der Headscale-Policy.

Liest die aktiven Mitglieder der konfigurierten Authentik-Gruppen, ordnet sie
ueber die OIDC-Provider-ID den Headscale-Usern zu, rendert daraus
``policy.template.hujson`` und setzt die Policy ueber die lokale
Headscale-CLI (Policy im Datenbank-Modus).

Nur Standardbibliothek, Python >= 3.11.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import difflib
import fcntl
import hashlib
import json
import logging
import os
import subprocess
import sys
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

log = logging.getLogger("hs-authentik-sync")

DEFAULT_CONFIG = "/etc/hs-authentik-sync/config.toml"
PLACEHOLDER_PREFIX = "@authentik:"

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CONFIG = 2
EXIT_GUARD = 3


class SyncError(Exception):
    """Fehler, der den Lauf ohne Aenderung beendet."""

    exit_code = EXIT_ERROR


class ConfigError(SyncError):
    exit_code = EXIT_CONFIG


class GuardError(SyncError):
    exit_code = EXIT_GUARD


# --------------------------------------------------------------------------
# Konfiguration
# --------------------------------------------------------------------------


@dataclasses.dataclass
class Config:
    authentik_url: str
    oidc_issuer: str
    template: Path
    groups: dict[str, str]
    apply: bool = False
    max_removals: int = 3
    expire_deactivated: bool = False
    headscale_bin: str = "headscale"
    state_dir: Path = Path("/var/lib/hs-authentik-sync")
    history_keep: int = 20
    timeout: float = 30.0
    token_file: Path | None = None

    @property
    def provider_prefix(self) -> str:
        # Headscale baut die Provider-ID als iss (ohne "/" am Ende) + "/" + sub.
        return self.oidc_issuer.rstrip("/") + "/"


def load_config(path: Path) -> Config:
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"Config nicht gefunden: {path}") from exc
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Config {path} nicht lesbar: {exc}") from exc

    known = {f.name for f in dataclasses.fields(Config)}
    unknown = set(raw) - known
    if unknown:
        raise ConfigError(f"Unbekannte Config-Schluessel: {', '.join(sorted(unknown))}")
    for key in ("authentik_url", "oidc_issuer", "template", "groups"):
        if key not in raw:
            raise ConfigError(f"Config-Schluessel fehlt: {key}")

    groups = raw["groups"]
    if not isinstance(groups, dict) or not groups:
        raise ConfigError("[groups] muss mindestens eine Gruppe enthalten")
    for name, placeholder in groups.items():
        if not isinstance(placeholder, str) or not placeholder.startswith(PLACEHOLDER_PREFIX):
            raise ConfigError(
                f"Platzhalter fuer Gruppe {name!r} muss mit {PLACEHOLDER_PREFIX!r} beginnen"
            )
    if len(set(groups.values())) != len(groups):
        raise ConfigError("Jeder Platzhalter darf nur einer Gruppe zugeordnet sein")

    cfg = Config(
        authentik_url=str(raw["authentik_url"]).rstrip("/"),
        oidc_issuer=str(raw["oidc_issuer"]),
        template=Path(raw["template"]),
        groups=dict(groups),
        apply=bool(raw.get("apply", False)),
        max_removals=int(raw.get("max_removals", 3)),
        expire_deactivated=bool(raw.get("expire_deactivated", False)),
        headscale_bin=str(raw.get("headscale_bin", "headscale")),
        state_dir=Path(raw.get("state_dir", "/var/lib/hs-authentik-sync")),
        history_keep=int(raw.get("history_keep", 20)),
        timeout=float(raw.get("timeout", 30)),
        token_file=Path(raw["token_file"]) if raw.get("token_file") else None,
    )
    for key in ("authentik_url", "oidc_issuer"):
        if not getattr(cfg, key).startswith("https://"):
            raise ConfigError(f"{key} muss mit https:// beginnen")
    if cfg.max_removals < 0 or cfg.history_keep < 1:
        raise ConfigError("max_removals >= 0 und history_keep >= 1 erwartet")
    return cfg


def read_token(cfg: Config) -> str:
    """Token aus systemd-Credentials, sonst aus ``token_file``."""
    candidates: list[Path] = []
    cred_dir = os.environ.get("CREDENTIALS_DIRECTORY")
    if cred_dir:
        candidates.append(Path(cred_dir) / "authentik_token")
    if cfg.token_file:
        candidates.append(cfg.token_file)
    for path in candidates:
        try:
            token = path.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ConfigError(f"Token {path} nicht lesbar: {exc}") from exc
        if token:
            return token
        raise ConfigError(f"Token-Datei {path} ist leer")
    raise ConfigError(
        "Kein Authentik-Token gefunden ($CREDENTIALS_DIRECTORY/authentik_token oder token_file)"
    )


# --------------------------------------------------------------------------
# HuJSON: Scanner, Normalisierung, Rendern
# --------------------------------------------------------------------------


def _scan(text: str) -> Iterator[tuple[str, str]]:
    """Zerlegt HuJSON in Segmente ``(art, text)``: 'str', 'comment', 'other'."""
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    break
                j += 1
            if j >= n:
                raise ValueError("HuJSON: String nicht abgeschlossen")
            yield "str", text[i : j + 1]
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            yield "comment", text[i:j]
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            if j < 0:
                raise ValueError("HuJSON: Blockkommentar nicht abgeschlossen")
            yield "comment", text[i : j + 2]
            i = j + 2
        else:
            j = i
            while j < n and text[j] != '"' and not text.startswith(("//", "/*"), j):
                j += 1
            yield "other", text[i:j]
            i = j


def hujson_to_json(text: str) -> str:
    """Entfernt Kommentare und Kommas vor ``]``/``}``."""
    out: list[str] = []
    for kind, seg in _scan(text):
        if kind == "comment":
            out.append("".join(ch if ch == "\n" else " " for ch in seg))
            continue
        if kind == "str":
            out.append(seg)
            continue
        for ch in seg:
            if ch in "]}":
                k = len(out) - 1
                while k >= 0 and out[k] in " \t\r\n":
                    k -= 1
                if k >= 0 and out[k] == ",":
                    out[k] = " "
            out.append(ch)
    return "".join(out)


def parse_hujson(text: str) -> Any:
    try:
        return json.loads(hujson_to_json(text))
    except (ValueError, json.JSONDecodeError) as exc:
        raise SyncError(f"HuJSON nicht parsebar: {exc}") from exc


def render_template(template: str, replacements: dict[str, list[str]]) -> str:
    """Ersetzt String-Elemente, die exakt einem Platzhalter entsprechen.

    Platzhalter in Kommentaren bleiben unberuehrt. Bei leerer Liste wird das
    Element samt folgendem Komma entfernt.
    """
    out: list[str] = []
    drop_comma = False
    seen: set[str] = set()
    for kind, seg in _scan(template):
        if kind == "str":
            value = json.loads(seg)
            if value in replacements:
                seen.add(value)
                members = replacements[value]
                if members:
                    out.append(", ".join(json.dumps(m) for m in members))
                else:
                    drop_comma = True
                continue
            drop_comma = False
            out.append(seg)
        elif kind == "comment":
            out.append(seg)
        else:
            if drop_comma:
                stripped = seg.lstrip()
                if stripped.startswith(","):
                    seg = seg[: len(seg) - len(stripped)] + stripped[1:]
                    drop_comma = False
                elif stripped:
                    drop_comma = False
            out.append(seg)
    missing = set(replacements) - seen
    if missing:
        raise ConfigError(f"Platzhalter nicht im Template: {', '.join(sorted(missing))}")
    return "".join(out)


def template_placeholders(template: str) -> set[str]:
    return {
        value
        for kind, seg in _scan(template)
        if kind == "str" and (value := json.loads(seg)).startswith(PLACEHOLDER_PREFIX)
    }


def placeholder_groups(template_data: Any, placeholders: set[str]) -> dict[str, list[str]]:
    """Ordnet jedem Platzhalter die Policy-Gruppen zu, in deren Liste er steht."""
    groups = template_data.get("groups") if isinstance(template_data, dict) else None
    if not isinstance(groups, dict):
        raise ConfigError("Template hat keinen 'groups'-Block")
    result: dict[str, list[str]] = {p: [] for p in placeholders}
    for gname, members in groups.items():
        if isinstance(members, list):
            for m in members:
                if m in result:
                    result[m].append(gname)
    orphans = [p for p, g in result.items() if not g]
    if orphans:
        raise ConfigError(
            f"Platzhalter muessen Elemente einer Gruppe unter 'groups' sein: {', '.join(orphans)}"
        )
    return result


def managed_members(policy_data: Any, group: str, prefix: str) -> set[str]:
    """Eintraege einer Policy-Gruppe, die zum konfigurierten Issuer gehoeren."""
    groups = policy_data.get("groups") if isinstance(policy_data, dict) else None
    members = groups.get(group, []) if isinstance(groups, dict) else []
    return {m for m in members if isinstance(m, str) and m.startswith(prefix) and m.endswith("@")}


# --------------------------------------------------------------------------
# Authentik
# --------------------------------------------------------------------------

Opener = Callable[..., Any]


class Authentik:
    page_size = 100

    def __init__(self, base_url: str, token: str, timeout: float, opener: Opener | None = None):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.opener = opener or urllib.request.urlopen

    def get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}/api/v3/{path.lstrip('/')}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/json",
                "User-Agent": f"hs-authentik-sync/{__version__}",
            },
        )
        try:
            with self.opener(req, timeout=self.timeout) as resp:
                body = resp.read()
        except urllib.error.HTTPError as exc:
            raise SyncError(f"Authentik {path}: HTTP {exc.code} {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise SyncError(f"Authentik {path}: {exc}") from exc
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise SyncError(f"Authentik {path}: ungueltiges JSON") from exc

    def paginate(self, path: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        page = 1
        for _ in range(10_000):
            data = self.get(path, {**params, "page": page, "page_size": self.page_size})
            if not isinstance(data, dict) or not isinstance(data.get("results"), list):
                raise SyncError(f"Authentik {path}: unerwartete Antwort")
            results.extend(data["results"])
            nxt = (data.get("pagination") or {}).get("next") or 0
            if not nxt:
                return results
            page = int(nxt)
        raise SyncError(f"Authentik {path}: Paginierung endet nicht")

    def whoami(self) -> str:
        data = self.get("core/users/me/")
        try:
            return str(data["user"]["username"])
        except (KeyError, TypeError) as exc:
            raise SyncError("Authentik core/users/me/: unerwartete Antwort") from exc

    def require_group(self, name: str) -> None:
        groups = self.paginate("core/groups/", {"name": name, "include_users": "false"})
        if not any(g.get("name") == name for g in groups):
            raise SyncError(f"Authentik-Gruppe {name!r} existiert nicht oder ist nicht sichtbar")

    def group_members(self, name: str) -> list[dict[str, Any]]:
        """Aktive Mitglieder einer Gruppe."""
        users = self.paginate(
            "core/users/",
            {"groups_by_name": name, "is_active": "true", "include_groups": "false"},
        )
        for u in users:
            if not isinstance(u.get("uid"), str) or not u["uid"]:
                raise SyncError(f"Authentik-User ohne uid in Gruppe {name!r}")
        # Doppelt absichern, falls der Filter ignoriert wird.
        return [u for u in users if u.get("is_active") is True]

    def inactive_users(self) -> list[dict[str, Any]]:
        users = self.paginate("core/users/", {"is_active": "false", "include_groups": "false"})
        return [u for u in users if u.get("is_active") is False and u.get("uid")]


# --------------------------------------------------------------------------
# Headscale
# --------------------------------------------------------------------------

Runner = Callable[..., subprocess.CompletedProcess]


class Headscale:
    def __init__(self, binary: str, timeout: float, runner: Runner | None = None):
        self.binary = binary
        self.timeout = timeout
        self.runner = runner or subprocess.run

    def run(self, *args: str) -> str:
        cmd = [self.binary, *args]
        try:
            proc = self.runner(
                cmd, capture_output=True, text=True, timeout=self.timeout, check=False
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SyncError(f"{' '.join(cmd)}: {exc}") from exc
        if proc.returncode != 0:
            msg = (proc.stderr or proc.stdout or "").strip()
            raise SyncError(f"{' '.join(cmd)} fehlgeschlagen ({proc.returncode}): {msg}")
        return proc.stdout

    def run_json(self, *args: str) -> Any:
        out = self.run(*args, "-o", "json")
        try:
            return json.loads(out) if out.strip() else []
        except json.JSONDecodeError as exc:
            raise SyncError(f"headscale {' '.join(args)}: ungueltiges JSON") from exc

    def users(self) -> list[dict[str, Any]]:
        data = self.run_json("users", "list")
        if not isinstance(data, list):
            raise SyncError("headscale users list: unerwartete Antwort")
        return data

    def nodes(self) -> list[dict[str, Any]]:
        data = self.run_json("nodes", "list")
        if not isinstance(data, list):
            raise SyncError("headscale nodes list: unerwartete Antwort")
        return data

    def policy_get(self) -> str:
        out = self.run("policy", "get")
        # Die CLI haengt per Println ein "\n" an.
        return out[:-1] if out.endswith("\n") else out

    def policy_check(self, path: Path) -> None:
        self.run("policy", "check", "-f", str(path))

    def policy_set(self, path: Path) -> None:
        self.run("policy", "set", "-f", str(path))

    def expire_node(self, node_id: int) -> None:
        self.run("nodes", "expire", "-i", str(node_id))


def headscale_by_sub(users: list[dict[str, Any]], prefix: str) -> dict[str, dict[str, Any]]:
    """Abbildung OIDC-``sub`` -> Headscale-User, nur fuer den eigenen Issuer."""
    result: dict[str, dict[str, Any]] = {}
    for u in users:
        pid = u.get("provider_id") or ""
        if not pid:
            continue
        if not pid.startswith(prefix):
            log.warning(
                "Headscale-User %s (id %s) ignoriert: provider_id %s passt nicht zum Issuer",
                u.get("name"),
                u.get("id"),
                pid,
            )
            continue
        result[pid[len(prefix) :]] = u
    return result


def _expiry(node: dict[str, Any]) -> dt.datetime | None:
    raw = node.get("expiry")
    if isinstance(raw, dict):
        secs = int(raw.get("seconds", 0) or 0)
        return dt.datetime.fromtimestamp(secs, dt.UTC) if secs > 0 else None
    if isinstance(raw, str) and raw and not raw.startswith("0001-"):
        try:
            return dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


# --------------------------------------------------------------------------
# Sync
# --------------------------------------------------------------------------


@dataclasses.dataclass
class Plan:
    rendered: str
    live: str
    added: dict[str, list[str]]
    removed: dict[str, list[str]]
    pending: dict[str, list[str]]
    emptied: list[str]

    @property
    def changed(self) -> bool:
        return self.rendered != self.live

    @property
    def removal_count(self) -> int:
        return sum(len(v) for v in self.removed.values())


def _label(user: dict[str, Any]) -> str:
    return f"{user.get('username') or '?'} ({user.get('uid')})"


def build_plan(cfg: Config, ak: Authentik, hs: Headscale) -> Plan:
    template = cfg.template.read_text(encoding="utf-8")
    found = template_placeholders(template)
    configured = set(cfg.groups.values())
    if found - configured:
        raise ConfigError(
            f"Platzhalter im Template ohne Config-Eintrag: {', '.join(sorted(found - configured))}"
        )
    ph_groups = placeholder_groups(parse_hujson(template), configured)

    prefix = cfg.provider_prefix
    hs_users = headscale_by_sub(hs.users(), prefix)

    replacements: dict[str, list[str]] = {}
    pending: dict[str, list[str]] = {}
    for ak_group, placeholder in cfg.groups.items():
        ak.require_group(ak_group)
        members = ak.group_members(ak_group)
        ids: list[str] = []
        for m in members:
            if m["uid"] in hs_users:
                ids.append(f"{prefix}{m['uid']}@")
            else:
                pending.setdefault(ak_group, []).append(_label(m))
        replacements[placeholder] = sorted(set(ids))

    rendered = render_template(template, replacements)
    new_data = parse_hujson(rendered)
    live = hs.policy_get()
    live_data = parse_hujson(live) if live.strip() else {}

    added: dict[str, list[str]] = {}
    removed: dict[str, list[str]] = {}
    emptied: list[str] = []
    policy_groups = sorted({g for gs in ph_groups.values() for g in gs})
    for group in policy_groups:
        new = managed_members(new_data, group, prefix)
        old = managed_members(live_data, group, prefix)
        if new - old:
            added[group] = sorted(new - old)
        if old - new:
            removed[group] = sorted(old - new)
        if old and not new:
            emptied.append(group)

    return Plan(rendered, live, added, removed, pending, emptied)


def check_guards(cfg: Config, plan: Plan, allow_empty: bool, allow_mass_removal: bool) -> None:
    if plan.emptied and not allow_empty:
        raise GuardError(
            f"Gruppe(n) {', '.join(plan.emptied)} wuerden leer - Abbruch (--allow-empty)"
        )
    if plan.removal_count > cfg.max_removals and not allow_mass_removal:
        raise GuardError(
            f"{plan.removal_count} Entfernungen > max_removals={cfg.max_removals} - "
            "Abbruch (--allow-mass-removal)"
        )


def log_summary(plan: Plan) -> None:
    for group, ids in plan.added.items():
        for i in ids:
            log.info("+ %s %s", group, i)
    for group, ids in plan.removed.items():
        for i in ids:
            log.info("- %s %s", group, i)
    for ak_group, labels in plan.pending.items():
        for label in labels:
            log.info("pending %s %s (noch nie bei Headscale angemeldet)", ak_group, label)


def policy_diff(plan: Plan) -> str:
    return "".join(
        difflib.unified_diff(
            plan.live.splitlines(keepends=True),
            plan.rendered.splitlines(keepends=True),
            fromfile="headscale (live)",
            tofile="gerendert",
        )
    )


def save_history(cfg: Config, rendered: str) -> Path:
    hist = cfg.state_dir / "history"
    hist.mkdir(parents=True, exist_ok=True)
    sha = hashlib.sha256(rendered.encode()).hexdigest()
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%SZ")
    path = hist / f"{stamp}-{sha[:12]}.hujson"
    path.write_text(rendered, encoding="utf-8")
    for old in sorted(hist.glob("*.hujson"))[: -cfg.history_keep]:
        old.unlink()
    state = {"applied_at": stamp, "sha256": sha, "file": path.name, "version": __version__}
    (cfg.state_dir / "state.json").write_text(json.dumps(state, indent=2) + "\n")
    return path


def apply_policy(cfg: Config, hs: Headscale, rendered: str) -> Path:
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="policy-", suffix=".hujson", dir=cfg.state_dir)
    tmp_path = Path(tmp)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(rendered)
        hs.policy_check(tmp_path)
        hs.policy_set(tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)
    return save_history(cfg, rendered)


def expire_deactivated(cfg: Config, ak: Authentik, hs: Headscale, dry_run: bool) -> int:
    inactive = ak.inactive_users()
    if not inactive:
        return 0
    by_sub = headscale_by_sub(hs.users(), cfg.provider_prefix)
    targets = {by_sub[u["uid"]]["id"]: u for u in inactive if u["uid"] in by_sub}
    if not targets:
        return 0
    now = dt.datetime.now(dt.UTC)
    count = 0
    for node in hs.nodes():
        user_id = (node.get("user") or {}).get("id")
        if user_id not in targets:
            continue
        exp = _expiry(node)
        if exp is not None and exp <= now:
            continue
        label = f"{node.get('given_name') or node.get('name')} (id {node.get('id')})"
        who = _label(targets[user_id])
        if dry_run:
            log.info(
                "[dry-run] wuerde Node %s von deaktiviertem User %s ablaufen lassen", label, who
            )
        else:
            hs.expire_node(int(node["id"]))
            log.info("Node %s von deaktiviertem User %s abgelaufen", label, who)
        count += 1
    return count


def run_check(cfg: Config, ak: Authentik, hs: Headscale) -> None:
    log.info("Authentik: angemeldet als %s", ak.whoami())
    for group in cfg.groups:
        ak.require_group(group)
        log.info(
            "Authentik: Gruppe %r sichtbar, %d aktive Mitglieder",
            group,
            len(ak.group_members(group)),
        )
    users = hs.users()
    log.info(
        "Headscale: %d User, %d mit passendem Issuer",
        len(users),
        len(headscale_by_sub(users, cfg.provider_prefix)),
    )
    hs.policy_get()
    log.info("Headscale: Policy lesbar")
    template = cfg.template.read_text(encoding="utf-8")
    placeholder_groups(parse_hujson(template), set(cfg.groups.values()))
    log.info("Template %s: ok", cfg.template)
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    probe = cfg.state_dir / ".write-test"
    probe.write_text("ok")
    probe.unlink()
    log.info("State-Verzeichnis %s: beschreibbar", cfg.state_dir)


def _lock(cfg: Config):
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    fh = open(cfg.state_dir / ".lock", "w")  # noqa: SIM115
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        fh.close()
        raise SyncError("Ein anderer Lauf ist aktiv") from exc
    return fh


def sync(cfg: Config, args: argparse.Namespace, ak: Authentik, hs: Headscale) -> int:
    if args.check:
        run_check(cfg, ak, hs)
        log.info("Check ok")
        return EXIT_OK

    plan = build_plan(cfg, ak, hs)

    if args.show:
        sys.stdout.write(plan.rendered)
        if not plan.rendered.endswith("\n"):
            sys.stdout.write("\n")
        return EXIT_OK

    dry_run = args.dry_run or not cfg.apply
    log_summary(plan)

    if not plan.changed:
        log.info("Policy unveraendert")
    else:
        check_guards(cfg, plan, args.allow_empty, args.allow_mass_removal)
        if dry_run:
            log.info("[dry-run] Policy wuerde geaendert:\n%s", policy_diff(plan))
        else:
            path = apply_policy(cfg, hs, plan.rendered)
            log.info("Policy gesetzt (%s)", path.name)

    if cfg.expire_deactivated:
        expire_deactivated(cfg, ak, hs, dry_run)

    log.info(
        "Fertig: +%d -%d pending %d%s",
        sum(len(v) for v in plan.added.values()),
        plan.removal_count,
        sum(len(v) for v in plan.pending.values()),
        " (dry-run)" if dry_run and plan.changed else "",
    )
    return EXIT_OK


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="hs-authentik-sync",
        description="Spiegelt Authentik-Gruppen in die Headscale-Policy.",
    )
    p.add_argument("-c", "--config", default=os.environ.get("HS_SYNC_CONFIG", DEFAULT_CONFIG))
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="nichts aendern, nur Diff zeigen")
    mode.add_argument("--check", action="store_true", help="nur Verbindungen und Rechte testen")
    mode.add_argument("--show", action="store_true", help="gerenderte Policy ausgeben")
    p.add_argument("--allow-empty", action="store_true", help="Gruppe darf leer werden")
    p.add_argument(
        "--allow-mass-removal",
        action="store_true",
        help="mehr als max_removals Entfernungen erlauben",
    )
    p.add_argument("-v", "--verbose", action="store_true")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(message)s",
        stream=sys.stderr,
    )
    try:
        cfg = load_config(Path(args.config))
        ak = Authentik(cfg.authentik_url, read_token(cfg), cfg.timeout)
        hs = Headscale(cfg.headscale_bin, cfg.timeout)
        lock = None if args.show else _lock(cfg)
        try:
            return sync(cfg, args, ak, hs)
        finally:
            if lock:
                lock.close()
    except SyncError as exc:
        log.error("%s - keine Aenderung", exc)
        return exc.exit_code
    except OSError as exc:
        log.error("%s - keine Aenderung", exc)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
