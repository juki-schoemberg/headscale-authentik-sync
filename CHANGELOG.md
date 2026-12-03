# Changelog

## [0.1.0] – unveröffentlicht

- Erste Version: Authentik-Gruppen → Platzhalter `"@authentik:<Gruppe>"` im
  Policy-Template → `headscale policy check/set`.
- Abgleich ausschließlich über `provider_id` = Issuer + `uid` (OIDC `sub`).
- Schutzregeln: Abbruch bei API-Fehlern, leerer Gruppe, zu vielen
  Entfernungen, fehlgeschlagenem `policy check`, fehlender Authentik-Gruppe.
- Diff gegen die live Policy (`headscale policy get`), Verlauf der letzten 20
  gesetzten Policies.
- Optional `expire_deactivated`: Geräte deaktivierter Authentik-User ablaufen lassen.
- `install.sh` mit sha256-Prüfung, systemd-Service (Sandbox) und Timer (5 min).
