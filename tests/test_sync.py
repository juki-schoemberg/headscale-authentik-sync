import argparse
import io
import json
import subprocess
import urllib.error
import urllib.parse
from pathlib import Path

import pytest

import hs_authentik_sync as m

ISSUER = "https://login.example.org/application/o/vpn/"
PREFIX = "https://login.example.org/application/o/vpn/"

TEMPLATE = """{
  // Tech-Admins kommen aus Authentik: "@authentik:Tech-Admins"
  "groups": {
    "group:tech-admins": ["@authentik:Tech-Admins"],
    "group:infra-owner": ["https://login.example.org/application/o/vpn/owner@"],
  },
  "tagOwners": { "tag:infra": ["group:infra-owner"] },
  "grants": [
    { "src": ["group:tech-admins"], "dst": ["tag:infra"], "ip": ["*"] },
  ],
}
"""


def pid(uid: str) -> str:
    return f"{PREFIX}{uid}@"


# --------------------------------------------------------------------------
# Fakes
# --------------------------------------------------------------------------


class FakeAuthentik:
    def __init__(self, members=None, groups=None, inactive=None):
        self.members = members if members is not None else {"Tech-Admins": []}
        self.groups = groups if groups is not None else set(self.members)
        self.inactive = inactive or []

    def whoami(self):
        return "svc-headscale-sync"

    def require_group(self, name):
        if name not in self.groups:
            raise m.SyncError(f"Gruppe {name} fehlt")

    def group_members(self, name):
        return [{"uid": u, "username": u, "is_active": True} for u in self.members.get(name, [])]

    def inactive_users(self):
        return [{"uid": u, "username": u, "is_active": False} for u in self.inactive]


class FakeHeadscale:
    def __init__(self, users, live, nodes=None, check_fails=False):
        self._users = [
            {"id": i + 1, "name": u, "provider_id": PREFIX + u, "provider": "oidc"}
            for i, u in enumerate(users)
        ]
        self.live = live
        self._nodes = nodes or []
        self.check_fails = check_fails
        self.set_calls: list[str] = []
        self.expired: list[int] = []

    def users(self):
        return self._users

    def nodes(self):
        return self._nodes

    def policy_get(self):
        return self.live

    def policy_check(self, path: Path):
        if self.check_fails:
            raise m.SyncError("policy check failed")
        assert path.exists()

    def policy_set(self, path: Path):
        text = path.read_text()
        self.set_calls.append(text)
        self.live = text

    def expire_node(self, node_id):
        self.expired.append(node_id)


def make_cfg(tmp_path, **kw):
    tpl = tmp_path / "policy.template.hujson"
    tpl.write_text(kw.pop("template", TEMPLATE))
    defaults = dict(
        authentik_url="https://login.example.org",
        oidc_issuer=ISSUER,
        template=tpl,
        groups={"Tech-Admins": "@authentik:Tech-Admins"},
        apply=True,
        state_dir=tmp_path / "state",
    )
    defaults.update(kw)
    return m.Config(**defaults)


def args(**kw):
    base = dict(dry_run=False, check=False, show=False, allow_empty=False, allow_mass_removal=False)
    base.update(kw)
    return argparse.Namespace(**base)


def rendered_for(uids):
    return m.render_template(TEMPLATE, {"@authentik:Tech-Admins": sorted(pid(u) for u in uids)})


# --------------------------------------------------------------------------
# HuJSON / Rendern
# --------------------------------------------------------------------------


def test_hujson_to_json_strips_comments_and_trailing_commas():
    data = m.parse_hujson(TEMPLATE)
    assert data["groups"]["group:tech-admins"] == ["@authentik:Tech-Admins"]
    assert data["grants"][0]["ip"] == ["*"]


def test_hujson_keeps_comment_markers_inside_strings():
    data = m.parse_hujson('{"a": "http://x/*y*/", /* c */ "b": [1,],}')
    assert data == {"a": "http://x/*y*/", "b": [1]}


def test_render_replaces_placeholder_but_not_comment():
    out = m.render_template(TEMPLATE, {"@authentik:Tech-Admins": [pid("a"), pid("b")]})
    assert '// Tech-Admins kommen aus Authentik: "@authentik:Tech-Admins"' in out
    data = m.parse_hujson(out)
    assert data["groups"]["group:tech-admins"] == [pid("a"), pid("b")]


@pytest.mark.parametrize(
    "src, expected",
    [
        ('{"g": ["@authentik:X"]}', []),
        ('{"g": ["@authentik:X", "a@"]}', ["a@"]),
        ('{"g": ["a@", "@authentik:X"]}', ["a@"]),
        ('{"g": ["a@", "@authentik:X", "b@"]}', ["a@", "b@"]),
        ('{"g": [\n  "@authentik:X", // kommentar\n  "a@",\n]}', ["a@"]),
    ],
)
def test_render_empty_group_stays_valid(src, expected):
    out = m.render_template(src, {"@authentik:X": []})
    assert m.parse_hujson(out)["g"] == expected


def test_render_escapes_values():
    out = m.render_template('{"g": ["@authentik:X"]}', {"@authentik:X": ['a"b@']})
    assert m.parse_hujson(out)["g"] == ['a"b@']


def test_render_missing_placeholder_fails():
    with pytest.raises(m.ConfigError):
        m.render_template('{"g": []}', {"@authentik:X": []})


def test_placeholder_outside_groups_fails():
    data = m.parse_hujson('{"groups": {}, "x": ["@authentik:X"]}')
    with pytest.raises(m.ConfigError):
        m.placeholder_groups(data, {"@authentik:X"})


# --------------------------------------------------------------------------
# Abgleich
# --------------------------------------------------------------------------


def test_headscale_by_sub_filters_foreign_issuer(caplog):
    users = [
        {"id": 1, "name": "a", "provider_id": PREFIX + "aaa"},
        {"id": 2, "name": "b", "provider_id": "https://evil.example/aaa"},
        {"id": 3, "name": "c", "provider_id": ""},
    ]
    result = m.headscale_by_sub(users, PREFIX)
    assert list(result) == ["aaa"]
    assert "passt nicht zum Issuer" in caplog.text


def test_provider_prefix_normalises_trailing_slash(tmp_path):
    cfg = make_cfg(tmp_path, oidc_issuer=ISSUER.rstrip("/"))
    assert cfg.provider_prefix == PREFIX


def test_plan_adds_members_and_reports_pending(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["alice", "bob"]})
    hs = FakeHeadscale(users=["alice"], live=rendered_for([]))
    plan = m.build_plan(cfg, ak, hs)
    assert plan.added == {"group:tech-admins": [pid("alice")]}
    assert plan.removed == {}
    assert plan.pending == {"Tech-Admins": ["bob (bob)"]}
    assert plan.changed


def test_static_owner_not_counted_as_managed(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["alice"]})
    hs = FakeHeadscale(users=["alice"], live=rendered_for(["alice"]))
    plan = m.build_plan(cfg, ak, hs)
    assert not plan.changed
    assert plan.added == plan.removed == {}


# --------------------------------------------------------------------------
# Sync + Schutzregeln
# --------------------------------------------------------------------------


def test_sync_applies_and_writes_history(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["alice"]})
    hs = FakeHeadscale(users=["alice"], live=rendered_for([]))
    assert m.sync(cfg, args(), ak, hs) == 0
    assert len(hs.set_calls) == 1
    assert pid("alice") in hs.set_calls[0]
    assert len(list((cfg.state_dir / "history").glob("*.hujson"))) == 1
    state = json.loads((cfg.state_dir / "state.json").read_text())
    assert state["file"].endswith(".hujson")
    # keine temporaeren Dateien uebrig
    assert not list(cfg.state_dir.glob("policy-*"))


def test_sync_no_change_does_nothing(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["alice"]})
    hs = FakeHeadscale(users=["alice"], live=rendered_for(["alice"]))
    assert m.sync(cfg, args(), ak, hs) == 0
    assert hs.set_calls == []


def test_sync_dry_run_when_apply_false(tmp_path):
    cfg = make_cfg(tmp_path, apply=False)
    ak = FakeAuthentik({"Tech-Admins": ["alice"]})
    hs = FakeHeadscale(users=["alice"], live=rendered_for([]))
    assert m.sync(cfg, args(), ak, hs) == 0
    assert hs.set_calls == []


def test_sync_dry_run_flag_overrides_apply(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["alice"]})
    hs = FakeHeadscale(users=["alice"], live=rendered_for([]))
    assert m.sync(cfg, args(dry_run=True), ak, hs) == 0
    assert hs.set_calls == []


def test_guard_empty_group(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": []})
    hs = FakeHeadscale(users=["alice"], live=rendered_for(["alice"]))
    with pytest.raises(m.GuardError):
        m.sync(cfg, args(), ak, hs)
    assert hs.set_calls == []
    assert m.sync(cfg, args(allow_empty=True), ak, hs) == 0
    assert len(hs.set_calls) == 1


def test_guard_mass_removal(tmp_path):
    cfg = make_cfg(tmp_path, max_removals=2)
    old = ["a", "b", "c", "d"]
    ak = FakeAuthentik({"Tech-Admins": ["a"]})
    hs = FakeHeadscale(users=old, live=rendered_for(old))
    with pytest.raises(m.GuardError, match="3 Entfernungen"):
        m.sync(cfg, args(), ak, hs)
    assert hs.set_calls == []
    assert m.sync(cfg, args(allow_mass_removal=True), ak, hs) == 0
    assert len(hs.set_calls) == 1


def test_guard_also_applies_in_dry_run(tmp_path):
    cfg = make_cfg(tmp_path, apply=False)
    ak = FakeAuthentik({"Tech-Admins": []})
    hs = FakeHeadscale(users=["alice"], live=rendered_for(["alice"]))
    with pytest.raises(m.GuardError):
        m.sync(cfg, args(), ak, hs)


def test_removal_within_limit(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["a"]})
    hs = FakeHeadscale(users=["a", "b"], live=rendered_for(["a", "b"]))
    assert m.sync(cfg, args(), ak, hs) == 0
    assert pid("b") not in hs.set_calls[0]


def test_policy_check_failure_keeps_old_policy(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["alice"]})
    live = rendered_for([])
    hs = FakeHeadscale(users=["alice"], live=live, check_fails=True)
    with pytest.raises(m.SyncError):
        m.sync(cfg, args(), ak, hs)
    assert hs.set_calls == []
    assert hs.live == live
    assert not (cfg.state_dir / "history").exists()


def test_missing_authentik_group_aborts(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["alice"]}, groups=set())
    hs = FakeHeadscale(users=["alice"], live=rendered_for([]))
    with pytest.raises(m.SyncError):
        m.sync(cfg, args(), ak, hs)
    assert hs.set_calls == []


def test_template_placeholder_without_config_fails(tmp_path):
    tpl = TEMPLATE.replace(
        '"group:infra-owner"', '"group:orga": ["@authentik:Orga"],\n"group:infra-owner"'
    )
    cfg = make_cfg(tmp_path, template=tpl)
    hs = FakeHeadscale(users=[], live=rendered_for([]))
    with pytest.raises(m.ConfigError, match="@authentik:Orga"):
        m.sync(cfg, args(), FakeAuthentik(), hs)


def test_history_is_pruned(tmp_path):
    cfg = make_cfg(tmp_path, history_keep=3)
    for i in range(5):
        m.save_history(cfg, f"policy {i}")
    files = sorted((cfg.state_dir / "history").glob("*.hujson"))
    assert len(files) <= 3


def test_show_prints_rendered(tmp_path, capsys):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["alice"]})
    hs = FakeHeadscale(users=["alice"], live=rendered_for([]))
    assert m.sync(cfg, args(show=True), ak, hs) == 0
    assert pid("alice") in capsys.readouterr().out
    assert hs.set_calls == []


def test_check_mode(tmp_path):
    cfg = make_cfg(tmp_path)
    ak = FakeAuthentik({"Tech-Admins": ["alice"]})
    hs = FakeHeadscale(users=["alice"], live=rendered_for([]))
    assert m.sync(cfg, args(check=True), ak, hs) == 0
    assert hs.set_calls == []


# --------------------------------------------------------------------------
# Deaktivierte User
# --------------------------------------------------------------------------


def test_expire_deactivated(tmp_path):
    cfg = make_cfg(tmp_path, expire_deactivated=True)
    nodes = [
        {"id": 10, "name": "laptop", "user": {"id": 2}},  # kein Ablauf gesetzt
        # schon abgelaufen:
        {"id": 11, "name": "phone", "user": {"id": 2}, "expiry": {"seconds": 1}},
        {"id": 12, "name": "pc", "user": {"id": 1}},  # aktiver User
        {"id": 13, "name": "tab", "user": {"id": 2}, "expiry": "2999-01-01T00:00:00Z"},
    ]
    ak = FakeAuthentik({"Tech-Admins": ["alice"]}, inactive=["mallory"])
    hs = FakeHeadscale(users=["alice", "mallory"], live=rendered_for(["alice"]), nodes=nodes)
    assert m.sync(cfg, args(), ak, hs) == 0
    assert hs.expired == [10, 13]


def test_expire_deactivated_dry_run(tmp_path):
    cfg = make_cfg(tmp_path, expire_deactivated=True, apply=False)
    nodes = [{"id": 10, "name": "laptop", "user": {"id": 2}}]
    ak = FakeAuthentik({"Tech-Admins": ["alice"]}, inactive=["mallory"])
    hs = FakeHeadscale(users=["alice", "mallory"], live=rendered_for(["alice"]), nodes=nodes)
    assert m.sync(cfg, args(), ak, hs) == 0
    assert hs.expired == []


# --------------------------------------------------------------------------
# Authentik-Client (HTTP gemockt)
# --------------------------------------------------------------------------


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def make_opener(pages):
    calls = []

    def opener(req, timeout):
        calls.append(req)
        q = urllib.parse.parse_qs(urllib.parse.urlparse(req.full_url).query)
        page = int(q.get("page", ["1"])[0])
        body = pages(req.full_url, page)
        if isinstance(body, Exception):
            raise body
        return FakeResp(body if isinstance(body, bytes) else json.dumps(body).encode())

    return opener, calls


def test_authentik_pagination_and_auth_header():
    def pages(url, page):
        users = {1: [{"uid": "a", "is_active": True}], 2: [{"uid": "b", "is_active": True}]}
        return {"pagination": {"next": 2 if page == 1 else 0}, "results": users[page]}

    opener, calls = make_opener(pages)
    ak = m.Authentik("https://ak.example", "tok", 5, opener)
    members = ak.group_members("Tech-Admins")
    assert [u["uid"] for u in members] == ["a", "b"]
    assert calls[0].get_header("Authorization") == "Bearer tok"
    assert "groups_by_name=Tech-Admins" in calls[0].full_url
    assert "is_active=true" in calls[0].full_url


def test_authentik_drops_inactive_even_if_filter_ignored():
    opener, _ = make_opener(
        lambda url, page: {
            "pagination": {"next": 0},
            "results": [{"uid": "a", "is_active": True}, {"uid": "b", "is_active": False}],
        }
    )
    ak = m.Authentik("https://ak.example", "tok", 5, opener)
    assert [u["uid"] for u in ak.group_members("X")] == ["a"]


@pytest.mark.parametrize(
    "body",
    [
        urllib.error.HTTPError("u", 403, "Forbidden", {}, None),
        urllib.error.URLError("timeout"),
        TimeoutError(),
        b"<html>",
        {"detail": "nope"},
    ],
)
def test_authentik_errors_raise(body):
    opener, _ = make_opener(lambda url, page: body)
    ak = m.Authentik("https://ak.example", "tok", 5, opener)
    with pytest.raises(m.SyncError):
        ak.group_members("X")


def test_authentik_user_without_uid_fails():
    opener, _ = make_opener(
        lambda url, page: {"pagination": {"next": 0}, "results": [{"is_active": True}]}
    )
    with pytest.raises(m.SyncError, match="uid"):
        m.Authentik("https://ak.example", "tok", 5, opener).group_members("X")


def test_require_group_exact_name():
    opener, _ = make_opener(
        lambda url, page: {"pagination": {"next": 0}, "results": [{"name": "Tech-Admins-Alt"}]}
    )
    with pytest.raises(m.SyncError):
        m.Authentik("https://ak.example", "tok", 5, opener).require_group("Tech-Admins")


# --------------------------------------------------------------------------
# Headscale-CLI (subprocess gemockt)
# --------------------------------------------------------------------------


def runner_returning(rc=0, out="", err=""):
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, rc, out, err)

    return run, calls


def test_headscale_users_json():
    run, calls = runner_returning(out=json.dumps([{"id": 1, "provider_id": "x"}]))
    hs = m.Headscale("headscale", 5, run)
    assert hs.users() == [{"id": 1, "provider_id": "x"}]
    assert calls[0] == ["headscale", "users", "list", "-o", "json"]


def test_headscale_error_raises():
    run, _ = runner_returning(rc=1, err="cannot connect to socket")
    with pytest.raises(m.SyncError, match="socket"):
        m.Headscale("headscale", 5, run).users()


def test_headscale_policy_get_strips_println_newline():
    run, _ = runner_returning(out="{\n}\n")
    assert m.Headscale("headscale", 5, run).policy_get() == "{\n}"


def test_headscale_missing_binary():
    def run(cmd, **kw):
        raise FileNotFoundError(cmd[0])

    with pytest.raises(m.SyncError):
        m.Headscale("/nope/headscale", 5, run).users()


# --------------------------------------------------------------------------
# Config / Token / main
# --------------------------------------------------------------------------

CONFIG = """
apply = false
authentik_url = "https://login.example.org"
oidc_issuer   = "https://login.example.org/application/o/vpn/"
template      = "{tpl}"
max_removals  = 3
expire_deactivated = false

[groups]
"Tech-Admins" = "@authentik:Tech-Admins"
"""


def test_load_example_config():
    cfg = m.load_config(Path(__file__).parent.parent / "examples" / "config.toml")
    assert cfg.apply is False
    assert cfg.groups == {"Tech-Admins": "@authentik:Tech-Admins"}


def test_example_template_is_valid():
    text = (Path(__file__).parent.parent / "examples" / "policy.template.hujson").read_text()
    data = m.parse_hujson(text)
    assert m.placeholder_groups(data, {"@authentik:Tech-Admins"}) == {
        "@authentik:Tech-Admins": ["group:tech-admins"]
    }


@pytest.mark.parametrize(
    "extra, msg",
    [
        ("bogus = 1\n", "Unbekannte"),
        ('[groups]\n"X" = "kein-platzhalter"\n', None),
    ],
)
def test_config_validation(tmp_path, extra, msg):
    text = CONFIG.format(tpl="/x")
    if extra.startswith("[groups]"):
        text = text.replace('"Tech-Admins" = "@authentik:Tech-Admins"', extra.split("\n", 1)[1])
    else:
        text = extra + text
    p = tmp_path / "c.toml"
    p.write_text(text)
    with pytest.raises(m.ConfigError):
        m.load_config(p)


def test_config_requires_https(tmp_path):
    p = tmp_path / "c.toml"
    p.write_text(CONFIG.format(tpl="/x").replace('https://login.example.org"', 'http://x"'))
    with pytest.raises(m.ConfigError, match="https"):
        m.load_config(p)


def test_token_from_credentials_directory(tmp_path, monkeypatch):
    (tmp_path / "authentik_token").write_text("secret\n")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path))
    assert m.read_token(make_cfg(tmp_path)) == "secret"


def test_token_missing(tmp_path, monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    with pytest.raises(m.ConfigError):
        m.read_token(make_cfg(tmp_path))


def test_main_returns_config_error(tmp_path, monkeypatch):
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)
    assert m.main(["-c", str(tmp_path / "missing.toml")]) == m.EXIT_CONFIG


def test_main_guard_exit_code(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    monkeypatch.setattr(m, "load_config", lambda p: cfg)
    monkeypatch.setattr(m, "read_token", lambda c: "tok")
    hs = FakeHeadscale(users=["alice"], live=rendered_for(["alice"]))
    monkeypatch.setattr(m, "Authentik", lambda *a: FakeAuthentik({"Tech-Admins": []}))
    monkeypatch.setattr(m, "Headscale", lambda *a: hs)
    assert m.main([]) == m.EXIT_GUARD
    assert hs.set_calls == []
