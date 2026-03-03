# Panopto GUID-Abruf (api0)

Ruft GUIDs aus einer SharePoint-Liste ab, triggert den
Panopto-Report-Abruf und markiert die Eintraege als erledigt.
Lauscht auf Port 8013.

---

## Inhaltsverzeichnis

- [Funktion](#funktion)
- [Konfiguration](#konfiguration)
- [Docker](#docker)
- [Admin-Panel](#admin-panel)

---

## Funktion

1. SharePoint-Liste "Liste Panopto Report GUIDs" wird abgefragt
2. Alle Eintraege mit `Hochgeladen = Nein` werden verarbeitet:
   - GUID wird geloggt
   - GET-Request an Upstream-Server: `/report/{guid}`
   - Antwort wird geloggt
   - Eintrag wird auf `Hochgeladen = Ja` gesetzt
3. Lauf erfolgt taeglich zur konfigurierten Uhrzeit (Standard 03:00)
4. Manueller Lauf jederzeit ueber das Admin-Panel moeglich

---

## Konfiguration

`config.yaml`:

```yaml
azure:
  tenantId: "TENANT_ID"
  clientId: "CLIENT_ID"
  clientSecret: "CLIENT_SECRET"

sharepoint:
  hostname: "bcwfom.sharepoint.com"
  sitePath: "/sites/DLS-ManagementundStudios"
  listName: "Liste Panopto Report GUIDs"

upstream:
  url: "http://server:4300/report"

timer:
  stunde: 3
  minute: 0

admin:
  passwort: "ampel"
```

Alle Einstellungen ausser Azure-Credentials koennen
ueber das Admin-Panel geaendert werden.

---

## Docker

Image bauen:

```
docker build -t panopto-guid-abruf:latest .
```

Starten:

```
docker compose up -d
```

Image exportieren:

```
docker save -o panopto-guid-abruf.tar panopto-guid-abruf:latest
```

Image importieren (auf Zielserver):

```
docker load -i panopto-guid-abruf.tar
```

---

## Admin-Panel

Erreichbar unter `/admin`. Passwort: `ampel`

Die Sitzung wird als HTTP-Cookie gespeichert.
Nach einem Neustart sind alle Anmeldungen ungueltig.

### Navigation

| Seite | Pfad | Beschreibung |
|-------|------|--------------|
| Ausfuehren | `/admin` | Manueller Lauf + letztes Ergebnis |
| Log | `/admin/logs` | Logdatei mit Log-leeren-Funktion |
| Health | `/admin/health` | Status der API |
| Einstellungen | `/admin/einstellungen` | Liste, Upstream-URL, Timer-Uhrzeit |

### Sicherheit

- CSRF-Schutz auf allen POST-Endpunkten
- Rate Limiting auf dem Login (5 Versuche / 5 Minuten)
- Session-Cookie: HttpOnly, Secure, SameSite=Strict
- HTTP Security Headers: X-Frame-Options, CSP, X-Content-Type-Options
- Logs und Admin nicht oeffentlich erreichbar

---

Die Logdatei wird unter `api0.log` gespeichert
(max. 5 MB, 3 Sicherungskopien).
