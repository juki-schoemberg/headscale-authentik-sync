# headscale-authentik-sync

Spiegelt die Mitglieder von Authentik-Gruppen (zuerst „Tech-Admins“) in Gruppen
der Headscale-Policy (`group:tech-admins`). Wer in Authentik dazukommt, hat nach
spätestens ~5 Minuten Zugriff; wer rausfliegt oder deaktiviert wird, verliert ihn
genauso schnell.

Hintergrund: Headscale nutzt OIDC-Gruppen nur als Login-Filter, nicht in der
Policy. Diese Lücke schließt der Sync.

- Ein Python-Skript, nur Standardbibliothek (Python ≥ 3.11, Debian 13 hat 3.13)
- Läuft auf dem Headscale-Host, spricht über die lokale CLI/Unix-Socket mit Headscale
- systemd-Timer, alle 5 Minuten, eigener User `hs-sync` in Gruppe `headscale`
- Getestet gegen die CLI von **Headscale 0.29** (Policy im Datenbank-Modus)

```
Authentik API (HTTPS, read-only Token)
        │  aktive Mitglieder der Gruppe + uid
        ▼
hs-authentik-sync (systemd oneshot, User hs-sync, Gruppe headscale)
        │  1. Mitglieder holen            4. Template rendern
        │  2. headscale users list        5. Diff gegen headscale policy get
        │  3. Abgleich provider_id        6. policy check → policy set
        ▼
Headscale (policy.mode: database)
```

## Funktionsweise

### Abgleich Authentik → Headscale

| Seite | Feld | Beispiel |
|---|---|---|
| Authentik | `uid` (= OIDC `sub` bei „Subject mode: hashed user ID“) | `f5dbe703…f494` |
| Headscale | `provider_id` = Issuer (ohne `/` am Ende) + `/` + `sub` | `https://login.juki-schoemberg.de/application/o/vpn/f5dbe703…f494` |
| Policy | `provider_id` + `@` | `"https://…/vpn/f5dbe703…f494@"` |

- Abgeglichen wird **nie über die E-Mail** (in Authentik änderbar).
- Gruppenmitglieder ohne Headscale-Login werden als `pending` geloggt und
  übersprungen; nach dem ersten Login greift der nächste Lauf.
- Deaktivierte Authentik-User (`is_active=false`) werden nie übernommen.
- Headscale-User mit fremdem Issuer werden ignoriert (Warnung im Log).

### Template

Quelle der Wahrheit ist `/etc/hs-authentik-sync/policy.template.hujson` (Vorlage:
[`examples/policy.template.hujson`](examples/policy.template.hujson)). Jedes
String-Element `"@authentik:<Gruppe>"` in einer Liste unter `groups` wird durch
die Provider-IDs der aktiven Mitglieder ersetzt. Ist die Gruppe leer, verschwindet
das Element. Kommentare bleiben unangetastet; das Template bleibt gültiges HuJSON.

Welche Authentik-Gruppe zu welchem Platzhalter gehört, steht in der Config unter
`[groups]`. Platzhalter im Template ohne Config-Eintrag (und umgekehrt) sind ein
Fehler.

> **Die Policy nie direkt in Headscale ändern** – der Sync überschreibt sie beim
> nächsten Lauf. Änderungen immer im Template.

### Ablauf pro Lauf

1. Config lesen, Token aus `$CREDENTIALS_DIRECTORY/authentik_token`.
2. Authentik: Gruppe muss existieren; `GET /api/v3/core/users/?groups_by_name=…&is_active=true` (paginiert).
3. `headscale users list -o json` → `provider_id` je User.
4. Template rendern, mit der live Policy (`headscale policy get`) vergleichen.
5. Nur bei Unterschied: Schutzregeln → `headscale policy check -f` → `headscale policy set -f` → Verlauf speichern.
6. Optional: Geräte deaktivierter User ablaufen lassen.
7. Zusammenfassung ins Journal: `+ …`, `- …`, `pending …`.

### Schutzregeln (fail closed)

| Regel | Verhalten |
|---|---|
| API-Fehler, Timeout, kaputtes JSON, CLI-Fehler | keine Änderung, Exit 1 |
| Authentik-Gruppe existiert nicht / nicht sichtbar | keine Änderung, Exit 1 |
| Gruppe würde leer, war vorher nicht leer | Abbruch, Exit 3 (Ausnahme: `--allow-empty`) |
| Mehr als `max_removals` Entfernungen (Standard 3) | Abbruch, Exit 3 (Ausnahme: `--allow-mass-removal`) |
| `policy check` schlägt fehl | Abbruch, alte Policy bleibt aktiv |
| `apply = false` (Standard) | nur Dry-Run mit Diff |
| Paralleler Lauf | Abbruch (Lock in `/var/lib/hs-authentik-sync/.lock`) |

Die Schutzregeln greifen auch im Dry-Run, damit man sie vorher sieht.

Exit-Codes: `0` ok · `1` Fehler · `2` Config-Fehler · `3` Schutzregel ausgelöst.

### Verlauf / Zurückrollen

Die letzten `history_keep` (20) gesetzten Policies liegen unter
`/var/lib/hs-authentik-sync/history/`, der zuletzt gesetzte Stand in `state.json`.

```bash
sudo ls /var/lib/hs-authentik-sync/history/
```

```bash
sudo -u hs-sync -g headscale headscale policy set -f /var/lib/hs-authentik-sync/history/<datei>.hujson
```

Achtung: Der nächste Lauf rendert wieder aus dem Template. Für ein dauerhaftes
Zurückrollen erst den Timer stoppen (`systemctl stop hs-authentik-sync.timer`)
oder das Template korrigieren.

## CLI

```
hs_authentik_sync.py [-c CONFIG] [--dry-run | --check | --show]
                     [--allow-empty] [--allow-mass-removal] [-v]
```

| Option | Wirkung |
|---|---|
| `--dry-run` | nichts ändern, Diff loggen (auch wenn `apply = true`) |
| `--check` | nur Verbindungen, Rechte, Template und State-Verzeichnis testen |
| `--show` | gerenderte Policy auf stdout ausgeben |
| `--allow-empty` | Gruppe darf leer werden |
| `--allow-mass-removal` | mehr als `max_removals` Entfernungen erlauben |

Manuell mit denselben Rechten wie der Timer:

```bash
sudo systemd-run --wait --pipe --collect -p User=hs-sync -p Group=headscale -p LoadCredential=authentik_token:/etc/hs-authentik-sync/authentik_token -p StateDirectory=hs-authentik-sync /usr/bin/python3 -I /opt/hs-authentik-sync/current/hs_authentik_sync.py --dry-run
```

## Einrichtung

### Authentik (einmalig)

1. Service-Account `svc-headscale-sync` anlegen.
2. Rolle mit nur `authentik_core.view_user` und `authentik_core.view_group`, dem
   Service-Account zuweisen.
3. API-Token für den Service-Account, Ablauf z.B. 1 Jahr. **Erinnerung zum
   Verlängern anlegen.**
4. In der Provider-Config der App `vpn` prüfen: **Subject mode = „Based on the
   User's hashed ID“**. Ändert sich das, passt der Abgleich nicht mehr (alle
   Mitglieder landen in `pending`).

### Server

Layout:

```
/opt/hs-authentik-sync/<version>/hs_authentik_sync.py
/opt/hs-authentik-sync/current -> <version>
/etc/hs-authentik-sync/config.toml             (root:headscale 0640)
/etc/hs-authentik-sync/policy.template.hujson  (root:headscale 0640)
/etc/hs-authentik-sync/authentik_token         (root:root 0600, via LoadCredential)
/var/lib/hs-authentik-sync/                    (StateDirectory)
```

Installieren / updaten:

```bash
curl -fsSLO https://github.com/juki-schoemberg/headscale-authentik-sync/releases/download/vX.Y.Z/install.sh
```

```bash
sudo bash install.sh vX.Y.Z
```

`install.sh` lädt Tarball + `SHA256SUMS`, prüft die Checksumme, legt den User
`hs-sync` an, installiert nach `/opt/hs-authentik-sync/vX.Y.Z`, setzt `current`,
legt fehlende Config-Dateien aus den Beispielen an (bestehende bleiben
unverändert), installiert die systemd-Units und führt `--check` aus. Nur wenn
der Check klappt, wird der Timer aktiviert. Die letzten drei Versionen bleiben
unter `/opt` liegen.

Solange das Repo privat ist, braucht der Download ein GitHub-Token
(`sudo GITHUB_TOKEN=… bash install.sh vX.Y.Z`) oder man lädt Tarball und
`SHA256SUMS` selbst herunter: `sudo bash install.sh vX.Y.Z --tarball … --sums …`.

Voraussetzungen auf dem Server:

- `headscale` im `PATH` (sonst `headscale_bin` setzen)
- Die Headscale-Config (`/etc/headscale/config.yaml`) muss für Gruppe
  `headscale` lesbar sein – die CLI liest daraus den Socket-Pfad.
- Socket `unix_socket_permission` erlaubt Gruppe `headscale` Schreibzugriff
  (z.B. `0770`).

Hinweis: Wer über den Socket mit Headscale spricht, hat faktisch volle
Admin-Rechte. Feinere Rechte bietet Headscale nicht – daher eigener User und
strenge systemd-Sandbox.

### Go-Live (einmalig)

1. Aktuelle Policy als `/etc/hs-authentik-sync/policy.template.hujson`
   übernehmen, Tech-Admins durch `"@authentik:Tech-Admins"` ersetzen. Im Repo
   unter `examples/` nur die Vorlage pflegen, die echte Policy liegt auf dem Server.
2. **Noch im Datei-Modus** einen Dry-Run machen (`policy get` funktioniert auch
   im Datei-Modus) und den Diff prüfen – im Idealfall nur Formatierung/Kommentare
   und die erwarteten Tech-Admins.
3. In `config.yaml`: `policy.mode: database`, `policy.path` entfernen,
   Headscale neu starten.
4. Sofort die bisherige Policy einmal manuell setzen (im DB-Modus ist die
   Policy nach dem Umstellen leer, `policy get` schlägt dann fehl und der Sync
   bricht ab):
   ```bash
   sudo headscale policy set -f /etc/headscale/policy.hujson
   ```
5. Dry-Run erneut prüfen, dann `apply = true` in der Config.
6. AIDE: `/var/lib/hs-authentik-sync` ausschließen, `/etc/hs-authentik-sync`
   bleibt überwacht.

### Optional: Geräte deaktivierter User ablaufen lassen

`expire_deactivated = true`: Für jeden in Authentik deaktivierten User (egal in
welcher Gruppe) mit passendem Headscale-User laufen alle noch gültigen Geräte
sofort ab (`headscale nodes expire -i <id>`). Bereits abgelaufene Geräte werden
übersprungen. Respektiert `apply`/`--dry-run`. Das ist das Gegenstück zur
Postfach-Sperre in `juki-mailcow-authentik-sync`.

## Entwicklung

```bash
pip install ruff pytest
```

```bash
ruff check . && ruff format --check . && pytest -q
```

Release: `__version__` in `hs_authentik_sync.py` und `CHANGELOG.md` anpassen,
Tag `vX.Y.Z` pushen. Die CI baut Tarball + `SHA256SUMS` und legt das
GitHub-Release an (inkl. `install.sh` als eigenes Asset).

## Lizenz

Apache License 2.0, siehe [LICENSE](LICENSE).
