# Panopto GUID-Abruf aus SharePoint
# FastAPI-Dienst, Port 8013
#
# Ablauf:
# 1. SharePoint-Liste auf neue GUIDs pruefen
#    (Hochgeladen = Nein)
# 2. Fuer jede GUID: Upstream-Request senden
# 3. Hochgeladen = Ja setzen
# Lauf taeglich zur konfigurierten Uhrzeit
# oder manuell ueber das Admin-Panel.

import html
import logging
import secrets
import threading
import time
import uvicorn
import yaml
from collections import defaultdict
from datetime import datetime, timedelta
from logging.handlers import RotatingFileHandler
from pathlib import Path
from fastapi import (
	Cookie,
	FastAPI,
	Form,
	HTTPException,
	Request,
)
from fastapi.responses import (
	HTMLResponse,
	JSONResponse,
	RedirectResponse,
)
from starlette.middleware.base import (
	BaseHTTPMiddleware,
)
import requests as httpRequests
import graph_client


# ---------------------------------------------------------------------------
# Konfiguration
# ---------------------------------------------------------------------------

PORT = 8013
UPSTREAM_TIMEOUT = 30
LOG_DATEI = Path(__file__).parent / "api0.log"
LOG_MAX_BYTES = 5_000_000
LOG_SICHERUNGEN = 3

_konfigPfad = (
	Path(__file__).parent / "config.yaml"
)
_konfiguration = yaml.safe_load(
	_konfigPfad.read_text()
)

ADMIN_PASSWORT: str = (
	_konfiguration
	.get("admin", {})
	.get("passwort", "ampel")
)
UPSTREAM_URL: str = (
	_konfiguration
	.get("upstream", {})
	.get(
		"url",
		"http://vorlesungs-aufzeichnungen"
		".bcw-intern.local:8012/report",
	)
)


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logger = logging.getLogger("api0")
logger.setLevel(logging.INFO)
logger.propagate = False

_logFormat = logging.Formatter(
	"%(asctime)s %(levelname)-8s %(message)s"
)
if not logger.handlers:
	_dateiHandler = RotatingFileHandler(
		LOG_DATEI,
		maxBytes=LOG_MAX_BYTES,
		backupCount=LOG_SICHERUNGEN,
	)
	_dateiHandler.setFormatter(_logFormat)
	logger.addHandler(_dateiHandler)

	_konsoleHandler = logging.StreamHandler()
	_konsoleHandler.setFormatter(_logFormat)
	logger.addHandler(_konsoleHandler)


# ---------------------------------------------------------------------------
# Sicherheit
# ---------------------------------------------------------------------------

# CSRF-Token: token -> Ablaufzeit (Unix-Timestamp)
_csrfTokens: dict[str, float] = {}
CSRF_TTL = 1800

# Rate Limiter: IP -> [Zeitstempel Fehlversuche]
_loginVersuche: dict = defaultdict(list)
MAX_VERSUCHE = 5
SPERRE_SEK = 300


class SicherheitsHeaderMiddleware(
	BaseHTTPMiddleware
):
	"""Setzt HTTP Security Header global."""

	async def dispatch(self, req, callNext):
		antwort = await callNext(req)
		h = antwort.headers
		h["X-Frame-Options"] = "DENY"
		h["X-Content-Type-Options"] = (
			"nosniff"
		)
		h["Content-Security-Policy"] = (
			"default-src 'self';"
			" frame-ancestors 'none';"
			" object-src 'none';"
			" style-src 'self' 'unsafe-inline';"
			" script-src 'self' 'unsafe-inline';"
		)
		return antwort


def csrfErzeugen() -> str:
	"""Erzeugt einmaligen CSRF-Token."""
	jetzt = time.time()
	abgelaufen = [
		t for t, exp in _csrfTokens.items()
		if exp < jetzt
	]
	for t in abgelaufen:
		del _csrfTokens[t]
	token = secrets.token_hex(32)
	_csrfTokens[token] = jetzt + CSRF_TTL
	return token


def csrfPruefen(token: str | None) -> bool:
	"""Prueft und verbraucht CSRF-Token."""
	if not token:
		return False
	ablauf = _csrfTokens.pop(token, None)
	if ablauf is None:
		return False
	return time.time() < ablauf


def loginGesperrt(ip: str) -> bool:
	"""Prueft ob IP gesperrt ist."""
	jetzt = time.time()
	versuche = _loginVersuche[ip]
	versuche[:] = [
		t for t in versuche
		if jetzt - t < SPERRE_SEK
	]
	return len(versuche) >= MAX_VERSUCHE


def loginFehlschlag(ip: str) -> None:
	"""Registriert fehlgeschlagenen Login."""
	_loginVersuche[ip].append(time.time())


# ---------------------------------------------------------------------------
# Anwendungszustand
# ---------------------------------------------------------------------------

anwendung = FastAPI(
	title="Panopto GUID-Abruf",
	docs_url=None,
	redoc_url=None,
)
anwendung.add_middleware(
	SicherheitsHeaderMiddleware
)

# Aktive Admin-Sitzungstoken
aktiveAnmeldungen: set[str] = set()

# Ergebnis des letzten Laufs
_letzterLauf: dict | None = None


# ---------------------------------------------------------------------------
# Naechtlicher Timer
# ---------------------------------------------------------------------------

def _timerZeit() -> tuple[int, int]:
	"""Liest Laufzeit aus Konfiguration."""
	t = _konfiguration.get("timer", {})
	return (
		int(t.get("stunde", 3)),
		int(t.get("minute", 0)),
	)


def _naechstesDreiUhr() -> float:
	"""Sekunden bis naechsten Timerlauf."""
	stunde, minute = _timerZeit()
	jetzt = datetime.now()
	naechste = jetzt.replace(
		hour=stunde,
		minute=minute,
		second=0,
		microsecond=0,
	)
	if naechste <= jetzt:
		naechste += timedelta(days=1)
	return (naechste - jetzt).total_seconds()


def _timerSchleife():
	"""Hintergrundthread: taeglich um 03:00."""
	while True:
		warteSek = _naechstesDreiUhr()
		logger.info(
			"Naechster automatischer Lauf"
			" in %.0f Sekunden (03:00 Uhr)",
			warteSek,
		)
		time.sleep(warteSek)
		logger.info(
			"Automatischer Lauf startet"
		)
		global _letzterLauf
		try:
			_letzterLauf = guidenAbrufen()
		except Exception as fehler:
			logger.error(
				"Automatischer Lauf"
				" Fehler: %s",
				fehler,
			)
			_letzterLauf = {
				"anzahl": 0,
				"guids": [],
				"zeitstempel": (
					datetime.now().strftime(
						"%Y-%m-%d %H:%M:%S"
					)
				),
				"fehler": str(fehler),
			}


@anwendung.on_event("startup")
def starteTimer():
	"""Startet den naechlichen Timer."""
	t = threading.Thread(
		target=_timerSchleife,
		daemon=True,
		name="NaechtlicherTimer",
	)
	t.start()
	logger.info("Timer gestartet")


# ---------------------------------------------------------------------------
# CSS
# ---------------------------------------------------------------------------

ADMIN_CSS = """
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: sans-serif;
    background: #f3f4f6;
    min-height: 100vh;
    display: flex;
    flex-direction: column;
  }
  .kopfzeile {
    background: #111827;
    color: white;
    padding: 0.75rem 1.5rem;
    display: flex;
    justify-content: space-between;
    align-items: center;
    box-shadow: 0 1px 3px rgba(0,0,0,0.3);
    position: sticky;
    top: 0;
    z-index: 10;
  }
  .kopfzeile-titel {
    font-weight: 700;
    font-size: 1.125rem;
    letter-spacing: 0.025em;
  }
  .abmelden-schaltflaeche {
    font-size: 0.875rem;
    color: #9ca3af;
    background: none;
    border: none;
    cursor: pointer;
  }
  .abmelden-schaltflaeche:hover { color: #f87171; }
  .seitenlayout { display: flex; flex: 1; }
  .seitenleiste {
    width: 12rem;
    background: white;
    border-right: 1px solid #e5e7eb;
    display: flex;
    flex-direction: column;
    padding: 1rem 0;
    position: fixed;
    top: 3rem;
    left: 0;
    height: 100%;
    overflow-y: auto;
  }
  .nav-link {
    display: block;
    padding: 0.5rem 1.25rem;
    font-size: 0.875rem;
    color: #4b5563;
    border-left: 4px solid transparent;
    text-decoration: none;
  }
  .nav-link:hover { background: #f3f4f6; }
  .nav-link-aktiv {
    display: block;
    padding: 0.5rem 1.25rem;
    font-size: 0.875rem;
    font-weight: 500;
    background: #eff6ff;
    color: #1d4ed8;
    border-left: 4px solid #2563eb;
    text-decoration: none;
  }
  .hauptinhalt {
    flex: 1;
    padding: 2rem;
    margin-left: 12rem;
    min-width: 0;
    overflow-x: hidden;
  }
  .inhalt-karte {
    background: white;
    border-radius: 0.5rem;
    box-shadow: 0 1px 3px rgba(0,0,0,0.1);
    padding: 2rem;
    max-width: 56rem;
  }
  .inhalt-karte-voll {
    background: white;
    border-radius: 0.5rem;
    box-shadow: 0 1px 3px rgba(0,0,0,0.1);
    padding: 1.5rem;
    width: 100%;
    display: flex;
    flex-direction: column;
  }
  .karte-titel {
    font-size: 1.25rem;
    font-weight: 700;
    color: #1f2937;
    margin-bottom: 1.5rem;
  }
  .meldung-erfolg {
    font-size: 0.875rem;
    color: #16a34a;
    margin-bottom: 1rem;
  }
  .meldung-fehler {
    font-size: 0.875rem;
    color: #dc2626;
    margin-bottom: 1rem;
  }
  .abschnitt {
    margin-top: 1.5rem;
    padding-top: 1.5rem;
    border-top: 1px solid #f3f4f6;
  }
  .health-status {
    display: flex;
    align-items: center;
    gap: 0.75rem;
    margin-bottom: 0.75rem;
  }
  .health-symbol { font-size: 1.875rem; }
  .health-text { font-size: 1rem; font-weight: 500; }
  .farbe-gruen { color: #16a34a; }
  .farbe-rot   { color: #dc2626; }
  .farbe-grau  { color: #6b7280; }
  .health-detail {
    font-size: 0.8rem;
    color: #6b7280;
    font-family: monospace;
    word-break: break-all;
    margin-bottom: 0.25rem;
  }
  .log-ausgabe {
    font-size: 0.75rem;
    color: #374151;
    background: #f9fafb;
    border: 1px solid #e5e7eb;
    border-radius: 0.375rem;
    padding: 1rem;
    overflow: auto;
    flex: 1;
    white-space: pre-wrap;
    font-family: monospace;
    max-height: calc(100vh - 12rem);
  }
  .login-seite {
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 100vh;
    background: #f3f4f6;
  }
  .login-karte {
    background: white;
    padding: 2rem;
    border-radius: 0.5rem;
    box-shadow: 0 1px 3px rgba(0,0,0,0.1);
    width: 20rem;
  }
  .login-titel {
    font-size: 1.25rem;
    font-weight: 700;
    color: #1f2937;
    margin-bottom: 1.5rem;
  }
  .formular-label {
    display: block;
    font-size: 0.875rem;
    color: #4b5563;
    margin-bottom: 0.25rem;
  }
  .passwort-eingabe {
    width: 100%;
    border: 1px solid #d1d5db;
    padding: 0.5rem 0.75rem;
    border-radius: 0.375rem;
    margin-bottom: 1rem;
    font-size: 1rem;
  }
  .passwort-eingabe:focus {
    outline: none;
    box-shadow: 0 0 0 2px #93c5fd;
  }
  .login-schaltflaeche {
    width: 100%;
    background: #2563eb;
    color: white;
    padding: 0.5rem;
    border-radius: 0.375rem;
    border: none;
    cursor: pointer;
    font-size: 1rem;
  }
  .login-schaltflaeche:hover { background: #1d4ed8; }
  .feld-label {
    display: block;
    font-size: 0.75rem;
    font-weight: 600;
    color: #6b7280;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    margin-bottom: 0.25rem;
  }
  .text-eingabe {
    width: 100%;
    border: 1px solid #d1d5db;
    padding: 0.5rem 0.75rem;
    border-radius: 0.375rem;
    margin-bottom: 0.75rem;
    font-size: 0.875rem;
    font-family: monospace;
  }
  .text-eingabe:focus {
    outline: none;
    box-shadow: 0 0 0 2px #93c5fd;
  }
  .btn-blau {
    background: #2563eb;
    color: white;
    border: none;
    padding: 0.5rem 1rem;
    border-radius: 0.375rem;
    cursor: pointer;
    font-size: 1rem;
  }
  .btn-blau:hover { background: #1d4ed8; }
  .btn-grau {
    background: none;
    color: #4b5563;
    border: 1px solid #d1d5db;
    padding: 0.5rem 1rem;
    border-radius: 0.375rem;
    cursor: pointer;
    font-size: 1rem;
  }
  .btn-grau:hover { background: #f3f4f6; }
  .btn-gruen {
    background: #16a34a;
    color: white;
    border: none;
    padding: 0.625rem 1.5rem;
    border-radius: 0.375rem;
    cursor: pointer;
    font-size: 1rem;
    font-weight: 500;
  }
  .btn-gruen:hover { background: #15803d; }
  table { width: 100%; border-collapse: collapse; }
  th {
    text-align: left;
    font-size: 0.75rem;
    font-weight: 600;
    color: #6b7280;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    padding: 0.75rem 1rem;
    border-bottom: 1px solid #e5e7eb;
    background: #f9fafb;
  }
  td {
    padding: 0.75rem 1rem;
    font-size: 0.875rem;
    color: #374151;
    border-bottom: 1px solid #f3f4f6;
    font-family: monospace;
  }
  tr:last-child td { border-bottom: none; }
  tr:hover td { background: #fafafa; }
  .badge-gruen {
    display: inline-block;
    background: #dcfce7;
    color: #166534;
    padding: 0.2rem 0.6rem;
    border-radius: 9999px;
    font-size: 0.75rem;
    font-weight: 500;
  }
  .badge-grau {
    display: inline-block;
    background: #f3f4f6;
    color: #6b7280;
    padding: 0.2rem 0.6rem;
    border-radius: 9999px;
    font-size: 0.75rem;
    font-weight: 500;
  }
"""


# ---------------------------------------------------------------------------
# HTML-Bausteine
# ---------------------------------------------------------------------------

NAVIGATIONS_EINTRAEGE = [
	("Ausfuehren",    "/admin"),
	("Log",           "/admin/logs"),
	("Health",        "/admin/health"),
	("Einstellungen", "/admin/einstellungen"),
]


def loginSeiteHtml(
	fehler: str = "",
	csrfToken: str = "",
) -> str:
	"""Baut Login-Seite mit CSRF-Token."""
	fehlerHtml = (
		f'<p class="meldung-fehler">'
		f'{html.escape(fehler)}</p>'
		if fehler else ""
	)
	return f"""<!DOCTYPE html>
<html lang="de">
<head>
  <meta charset="UTF-8">
  <title>Admin Login</title>
  <style>{ADMIN_CSS}</style>
</head>
<body>
  <div class="login-seite">
    <div class="login-karte">
      <h1 class="login-titel">Admin Login</h1>
      {fehlerHtml}
      <form method="post" action="/admin/login">
        <input type="hidden" name="csrf"
          value="{csrfToken}">
        <label class="formular-label">
          Passwort
        </label>
        <input
          type="password"
          name="passwort"
          class="passwort-eingabe"
          autofocus
        >
        <button
          type="submit"
          class="login-schaltflaeche"
        >Einloggen</button>
      </form>
    </div>
  </div>
</body>
</html>"""


def adminSeiteBauen(
	titel: str,
	inhalt: str,
	aktiv: str,
	csrfLogout: str = "",
) -> str:
	"""Baut Admin-Panel HTML mit Seitenleiste."""
	navHtml = ""
	for bezeichnung, pfad in NAVIGATIONS_EINTRAEGE:
		css = (
			"nav-link-aktiv"
			if pfad == aktiv
			else "nav-link"
		)
		navHtml += (
			f'<a href="{pfad}"'
			f' class="{css}">'
			f'{bezeichnung}</a>\n'
		)
	return f"""<!DOCTYPE html>
<html lang="de">
<head>
  <meta charset="UTF-8">
  <title>Admin - {html.escape(titel)}</title>
  <style>{ADMIN_CSS}</style>
</head>
<body>
  <header class="kopfzeile">
    <span class="kopfzeile-titel">
      Admin Panel
    </span>
    <form method="post" action="/admin/logout">
      <input type="hidden" name="csrf"
        value="{csrfLogout}">
      <button class="abmelden-schaltflaeche">
        Logout
      </button>
    </form>
  </header>
  <div class="seitenlayout">
    <nav class="seitenleiste">
      {navHtml}
    </nav>
    <main class="hauptinhalt">
      {inhalt}
    </main>
  </div>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Hilfsfunktionen
# ---------------------------------------------------------------------------

def istAngemeldet(
	sitzungsToken: str | None,
) -> bool:
	"""Prueft ob Sitzungstoken gueltig ist."""
	return (
		sitzungsToken is not None
		and sitzungsToken in aktiveAnmeldungen
	)


# ---------------------------------------------------------------------------
# Kernfunktion: GUID-Abruf
# ---------------------------------------------------------------------------

def guidenAbrufen() -> dict:
	"""Holt GUIDs aus SP wo Hochgeladen=Nein.

	Loggt jede GUID und setzt Hochgeladen=Ja.
	Gibt dict mit guids und zeitstempel zurueck.
	"""
	azure = _konfiguration.get("azure", {})
	sp = _konfiguration.get("sharepoint", {})

	token = graph_client.getAccessTokenApp(
		azure["tenantId"],
		azure["clientId"],
		azure["clientSecret"],
	)
	siteId = graph_client.getSiteId(
		sp["hostname"],
		sp["sitePath"],
		token,
	)
	listId = graph_client.getListId(
		siteId,
		sp["listName"],
		token,
	)
	items = graph_client.getListItems(
		siteId, listId, token
	)

	guids = []
	for item in items:
		fields = item.get("fields", {})
		hochgeladen = fields.get("Hochgeladen")
		if hochgeladen:
			continue
		guid = fields.get("Title", "").strip()
		if not guid:
			continue
		itemId = item.get("id")
		logger.info("GUID: %s", guid)
		upstreamUrl = (
			_konfiguration
			.get("upstream", {})
			.get("url", UPSTREAM_URL)
		)
		zielUrl = f"{upstreamUrl}/{guid}"
		try:
			antwort = httpRequests.get(
				zielUrl,
				timeout=UPSTREAM_TIMEOUT,
			)
			logger.info(
				"Upstream %s -> %s",
				zielUrl,
				antwort.text.strip(),
			)
		except Exception as upsFehler:
			logger.error(
				"Upstream Fehler %s: %s",
				zielUrl,
				upsFehler,
			)
		graph_client.updateListItem(
			siteId,
			listId,
			itemId,
			{"Hochgeladen": True},
			token,
		)
		guids.append(guid)

	logger.info(
		"Lauf abgeschlossen: %d GUID(s)",
		len(guids),
	)
	return {
		"anzahl": len(guids),
		"guids": guids,
		"zeitstempel": datetime.now().strftime(
			"%Y-%m-%d %H:%M:%S"
		),
		"fehler": None,
	}


# ---------------------------------------------------------------------------
# Oeffentliche Endpunkte
# ---------------------------------------------------------------------------

@anwendung.get("/")
async def startseite():
	"""Weiterleitung zum Admin-Panel."""
	return RedirectResponse(url="/admin")


@anwendung.get("/health")
async def health():
	"""Minimaler Status-Endpunkt."""
	return JSONResponse({"status": "ok"})


# ---------------------------------------------------------------------------
# Admin-Endpunkte
# ---------------------------------------------------------------------------

@anwendung.get(
	"/admin",
	response_class=HTMLResponse,
	include_in_schema=False,
)
def adminHauptseite(
	session: str | None = Cookie(
		default=None
	),
	status: str | None = None,
):
	"""Admin-Panel: GUID-Abruf starten."""
	if not istAngemeldet(session):
		return HTMLResponse(
			loginSeiteHtml(
				csrfToken=csrfErzeugen()
			)
		)

	meldung = ""
	if status == "ok":
		meldung = (
			'<p class="meldung-erfolg">'
			'Lauf erfolgreich.</p>'
		)
	elif status == "fehler":
		meldung = (
			'<p class="meldung-fehler">'
			'Fehler beim Ausfuehren.</p>'
		)

	ergebnisHtml = ""
	if _letzterLauf is not None:
		lf = _letzterLauf
		if lf.get("fehler"):
			ergebnisHtml = f"""
<div class="abschnitt">
  <p class="meldung-fehler">
    Letzter Fehler: {html.escape(lf['fehler'])}
  </p>
</div>"""
		else:
			guidListeHtml = "".join(
				f"<tr><td>{html.escape(g)}</td></tr>"
				for g in lf["guids"]
			) or (
				"<tr><td style='color:#6b7280'>"
				"Keine neuen GUIDs gefunden."
				"</td></tr>"
			)
			ergebnisHtml = f"""
<div class="abschnitt">
  <p class="health-detail">
    Letzter Lauf: {lf['zeitstempel']}
    &mdash; {lf['anzahl']} GUID(s)
  </p>
  <table style="margin-top:0.75rem">
    <thead>
      <tr><th>GUID</th></tr>
    </thead>
    <tbody>{guidListeHtml}</tbody>
  </table>
</div>"""

	sp = _konfiguration.get("sharepoint", {})
	listName = html.escape(
		sp.get("listName", "")
	)
	warteSek = _naechstesDreiUhr()
	naechsterLauf = (
		datetime.now()
		+ timedelta(seconds=warteSek)
	).strftime("%Y-%m-%d 03:00")
	csrfRun = csrfErzeugen()
	csrfLogout = csrfErzeugen()

	inhalt = f"""
<div class="inhalt-karte">
  <h1 class="karte-titel">Ausfuehren</h1>
  {meldung}
  <p class="health-detail"
    style="margin-bottom:0.25rem">
    Liste: {listName}
  </p>
  <p class="health-detail"
    style="margin-bottom:1rem">
    Naechster automatischer Lauf:
    {naechsterLauf}
  </p>
  <form method="post"
    action="/admin/ausfuehren">
    <input type="hidden" name="csrf"
      value="{csrfRun}">
    <button type="submit" class="btn-gruen">
      Jetzt ausfuehren
    </button>
  </form>
  {ergebnisHtml}
</div>"""
	return HTMLResponse(
		adminSeiteBauen(
			"Ausfuehren",
			inhalt,
			"/admin",
			csrfLogout,
		)
	)


@anwendung.post(
	"/admin/login",
	include_in_schema=False,
)
def adminAnmelden(
	request: Request,
	passwort: str = Form(...),
	csrf: str = Form(default=""),
):
	"""Anmeldung mit CSRF und Rate Limiting."""
	ip = request.client.host
	if loginGesperrt(ip):
		return HTMLResponse(
			loginSeiteHtml(
				fehler=(
					"Zu viele Versuche."
					" Bitte warten."
				),
				csrfToken=csrfErzeugen(),
			),
			status_code=429,
		)
	if not csrfPruefen(csrf):
		return HTMLResponse(
			loginSeiteHtml(
				fehler="Ungueltige Anfrage.",
				csrfToken=csrfErzeugen(),
			),
			status_code=403,
		)
	if passwort != ADMIN_PASSWORT:
		loginFehlschlag(ip)
		logger.warning(
			"Fehlgeschlagener Login von %s",
			ip,
		)
		return HTMLResponse(
			loginSeiteHtml(
				fehler="Falsches Passwort.",
				csrfToken=csrfErzeugen(),
			),
			status_code=401,
		)
	token = secrets.token_hex(32)
	aktiveAnmeldungen.add(token)
	logger.info(
		"Admin-Login von %s", ip
	)
	antwort = RedirectResponse(
		url="/admin", status_code=303
	)
	antwort.set_cookie(
		"session",
		token,
		httponly=True,
		secure=True,
		samesite="strict",
	)
	return antwort


@anwendung.post(
	"/admin/logout",
	include_in_schema=False,
)
def adminAbmelden(
	session: str | None = Cookie(
		default=None
	),
	csrf: str = Form(default=""),
):
	"""Abmeldung mit CSRF."""
	if not csrfPruefen(csrf):
		raise HTTPException(
			status_code=403,
			detail="Ungueltige Anfrage",
		)
	aktiveAnmeldungen.discard(session)
	logger.info("Admin-Logout")
	antwort = RedirectResponse(
		url="/admin", status_code=303
	)
	antwort.delete_cookie("session")
	return antwort


@anwendung.post(
	"/admin/ausfuehren",
	include_in_schema=False,
)
def adminAusfuehren(
	session: str | None = Cookie(
		default=None
	),
	csrf: str = Form(default=""),
):
	"""Startet GUID-Abruf aus SharePoint."""
	if not istAngemeldet(session):
		return RedirectResponse(
			url="/admin", status_code=303
		)
	if not csrfPruefen(csrf):
		raise HTTPException(
			status_code=403,
			detail="Ungueltige Anfrage",
		)
	global _letzterLauf
	try:
		_letzterLauf = guidenAbrufen()
		return RedirectResponse(
			url="/admin?status=ok",
			status_code=303,
		)
	except Exception as fehler:
		logger.error(
			"Fehler beim Ausfuehren: %s",
			fehler,
		)
		_letzterLauf = {
			"anzahl": 0,
			"guids": [],
			"zeitstempel": (
				datetime.now().strftime(
					"%Y-%m-%d %H:%M:%S"
				)
			),
			"fehler": str(fehler),
		}
		return RedirectResponse(
			url="/admin?status=fehler",
			status_code=303,
		)


@anwendung.get(
	"/admin/logs",
	response_class=HTMLResponse,
	include_in_schema=False,
)
def adminLogsSeite(
	session: str | None = Cookie(
		default=None
	),
):
	"""Admin-Panel: Log-Anzeige."""
	if not istAngemeldet(session):
		return RedirectResponse(
			url="/admin", status_code=303
		)
	try:
		logInhalt = html.escape(
			LOG_DATEI.read_text(
				encoding="utf-8"
			)
		)
	except FileNotFoundError:
		logInhalt = "Logdatei nicht vorhanden."

	csrfLeeren = csrfErzeugen()
	inhalt = f"""
<div class="inhalt-karte-voll">
  <div style="display:flex;
    justify-content:space-between;
    align-items:center;
    margin-bottom:1rem">
    <h1 class="karte-titel"
      style="margin:0">Log</h1>
    <form method="post"
      action="/admin/logs/leeren">
      <input type="hidden" name="csrf"
        value="{csrfLeeren}">
      <button type="submit" class="btn-grau">
        Log leeren
      </button>
    </form>
  </div>
  <pre class="log-ausgabe"
    id="logBox">{logInhalt}</pre>
</div>
<script>
  const b = document.getElementById('logBox');
  b.scrollTop = b.scrollHeight;
</script>"""
	return HTMLResponse(
		adminSeiteBauen(
			"Log",
			inhalt,
			"/admin/logs",
			csrfErzeugen(),
		)
	)


@anwendung.post(
	"/admin/logs/leeren",
	include_in_schema=False,
)
def adminLogLeeren(
	session: str | None = Cookie(
		default=None
	),
	csrf: str = Form(default=""),
):
	"""Leert die Logdatei."""
	if not istAngemeldet(session):
		return RedirectResponse(
			url="/admin", status_code=303
		)
	if not csrfPruefen(csrf):
		raise HTTPException(
			status_code=403,
			detail="Ungueltige Anfrage",
		)
	try:
		LOG_DATEI.write_text(
			"", encoding="utf-8"
		)
		logger.info("Log geleert")
	except Exception as fehler:
		logger.error(
			"Fehler beim Leeren: %s", fehler
		)
	return RedirectResponse(
		url="/admin/logs", status_code=303
	)


@anwendung.get(
	"/admin/health",
	response_class=HTMLResponse,
	include_in_schema=False,
)
def adminHealthSeite(
	session: str | None = Cookie(
		default=None
	),
):
	"""Admin-Panel: Health-Anzeige."""
	if not istAngemeldet(session):
		return RedirectResponse(
			url="/admin", status_code=303
		)

	sp = _konfiguration.get("sharepoint", {})
	spInfo = html.escape(
		f"{sp.get('hostname', '')}"
		f"{sp.get('sitePath', '')}"
	)
	listName = html.escape(
		sp.get("listName", "")
	)

	laufInfo = "Noch kein Lauf."
	if _letzterLauf is not None:
		laufInfo = (
			f"Letzter Lauf: "
			f"{_letzterLauf['zeitstempel']}"
			f" &mdash; "
			f"{_letzterLauf['anzahl']} GUID(s)"
		)

	inhalt = f"""
<div class="inhalt-karte">
  <h1 class="karte-titel">Health</h1>
  <div class="health-status">
    <span class="health-symbol farbe-gruen">
      &#10003;
    </span>
    <span class="health-text farbe-gruen">
      API laeuft &mdash; Port {PORT}
    </span>
  </div>
  <div class="abschnitt">
    <p class="health-detail">
      SharePoint: {spInfo}
    </p>
    <p class="health-detail">
      Liste: {listName}
    </p>
    <p class="health-detail"
      style="margin-top:0.5rem">
      {laufInfo}
    </p>
  </div>
</div>"""
	return HTMLResponse(
		adminSeiteBauen(
			"Health",
			inhalt,
			"/admin/health",
			csrfErzeugen(),
		)
	)


@anwendung.get(
	"/admin/einstellungen",
	response_class=HTMLResponse,
	include_in_schema=False,
)
def adminEinstellungenSeite(
	session: str | None = Cookie(
		default=None
	),
	status: str | None = None,
):
	"""Admin-Panel: Einstellungen."""
	if not istAngemeldet(session):
		return RedirectResponse(
			url="/admin", status_code=303
		)

	meldung = ""
	if status == "ok":
		meldung = (
			'<p class="meldung-erfolg">'
			'Einstellungen gespeichert.</p>'
		)
	elif status == "fehler":
		meldung = (
			'<p class="meldung-fehler">'
			'Fehler beim Speichern.</p>'
		)

	sp = _konfiguration.get("sharepoint", {})
	listName = html.escape(
		sp.get("listName", "")
	)
	upstreamUrl = html.escape(
		_konfiguration
		.get("upstream", {})
		.get("url", UPSTREAM_URL)
	)
	timerStunde, timerMinute = _timerZeit()
	csrfSave = csrfErzeugen()
	csrfLogout = csrfErzeugen()

	inhalt = f"""
<div class="inhalt-karte">
  <h1 class="karte-titel">Einstellungen</h1>
  {meldung}
  <form method="post"
    action="/admin/einstellungen">
    <input type="hidden" name="csrf"
      value="{csrfSave}">
    <label class="feld-label">
      SharePoint-Listenname
    </label>
    <input class="text-eingabe" type="text"
      name="listName"
      value="{listName}">
    <label class="feld-label">
      Upstream-URL
    </label>
    <input class="text-eingabe" type="text"
      name="upstreamUrl"
      value="{upstreamUrl}">
    <label class="feld-label">
      Timer - Uhrzeit (HH MM)
    </label>
    <div style="display:flex;gap:0.5rem;
      margin-bottom:0.75rem">
      <input class="text-eingabe"
        type="number" name="timerStunde"
        min="0" max="23"
        style="margin:0;width:5rem"
        value="{timerStunde}">
      <input class="text-eingabe"
        type="number" name="timerMinute"
        min="0" max="59"
        style="margin:0;width:5rem"
        value="{timerMinute}">
    </div>
    <button type="submit" class="btn-blau">
      Speichern
    </button>
  </form>
</div>"""
	return HTMLResponse(
		adminSeiteBauen(
			"Einstellungen",
			inhalt,
			"/admin/einstellungen",
			csrfLogout,
		)
	)


@anwendung.post(
	"/admin/einstellungen",
	include_in_schema=False,
)
def adminEinstellungenSpeichern(
	session: str | None = Cookie(
		default=None
	),
	listName: str = Form(...),
	upstreamUrl: str = Form(...),
	timerStunde: int = Form(...),
	timerMinute: int = Form(...),
	csrf: str = Form(default=""),
):
	"""Speichert Einstellungen."""
	if not istAngemeldet(session):
		return RedirectResponse(
			url="/admin", status_code=303
		)
	if not csrfPruefen(csrf):
		raise HTTPException(
			status_code=403,
			detail="Ungueltige Anfrage",
		)
	global _konfiguration
	try:
		_konfiguration["sharepoint"][
			"listName"
		] = listName
		if "upstream" not in _konfiguration:
			_konfiguration["upstream"] = {}
		_konfiguration["upstream"][
			"url"
		] = upstreamUrl
		if "timer" not in _konfiguration:
			_konfiguration["timer"] = {}
		_konfiguration["timer"][
			"stunde"
		] = timerStunde
		_konfiguration["timer"][
			"minute"
		] = timerMinute
		_konfigPfad.write_text(
			yaml.dump(_konfiguration),
			encoding="utf-8",
		)
		logger.info(
			"Einstellungen gespeichert:"
			" Liste=%s Upstream=%s"
			" Timer=%02d:%02d",
			listName,
			upstreamUrl,
			timerStunde,
			timerMinute,
		)
		return RedirectResponse(
			url=(
				"/admin/einstellungen"
				"?status=ok"
			),
			status_code=303,
		)
	except Exception as fehler:
		logger.error(
			"Fehler beim Speichern: %s",
			fehler,
		)
		return RedirectResponse(
			url=(
				"/admin/einstellungen"
				"?status=fehler"
			),
			status_code=303,
		)


# ---------------------------------------------------------------------------
# Einstiegspunkt
# ---------------------------------------------------------------------------

def main():
	"""Startet den uvicorn-Server."""
	uvicorn.run(
		"main:anwendung",
		host="0.0.0.0",
		port=PORT,
		reload=False,
	)


if __name__ == "__main__":
	main()
