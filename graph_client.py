# graph_client.py
# Microsoft Graph API Client

import time
import logging
import requests
from msal import ConfidentialClientApplication

RETRY_STATUS_CODES = {429, 503, 504}
MAX_RETRIES = 5
TIMEOUT_SEC = 30


def getAccessTokenApp(
	tenantId: str,
	clientId: str,
	clientSecret: str,
) -> str:
	"""Token via Client Credentials Flow."""
	app = ConfidentialClientApplication(
		client_id=clientId,
		client_credential=clientSecret,
		authority=(
			"https://login.microsoftonline.com"
			f"/{tenantId}"
		),
	)
	scopes = [
		"https://graph.microsoft.com/.default"
	]
	result = app.acquire_token_for_client(
		scopes=scopes
	)
	if "access_token" not in result:
		raise RuntimeError(
			"Token Fehler: "
			+ result.get(
				"error_description", ""
			)
		)
	return result["access_token"]


def graphGet(
	url: str,
	token: str,
	params: dict = None,
) -> dict:
	"""GET Request an Graph API."""
	headers = {
		"Authorization": f"Bearer {token}"
	}
	for attempt in range(MAX_RETRIES):
		try:
			resp = requests.get(
				url,
				headers=headers,
				params=params,
				timeout=TIMEOUT_SEC,
			)
			if (
				resp.status_code
				in RETRY_STATUS_CODES
			):
				sleepSek = min(
					60, 2 ** attempt
				)
				logging.warning(
					"Retry %d/%d",
					attempt + 1,
					MAX_RETRIES,
				)
				time.sleep(sleepSek)
				continue
			resp.raise_for_status()
			return resp.json()
		except requests.exceptions.Timeout:
			if attempt < MAX_RETRIES - 1:
				time.sleep(2 ** attempt)
				continue
			raise
	raise RuntimeError("GET fehlgeschlagen")


def graphPatch(
	url: str,
	token: str,
	daten: dict,
) -> None:
	"""PATCH Request an Graph API."""
	headers = {
		"Authorization": f"Bearer {token}",
		"Content-Type": "application/json",
	}
	for attempt in range(MAX_RETRIES):
		try:
			resp = requests.patch(
				url,
				headers=headers,
				json=daten,
				timeout=TIMEOUT_SEC,
			)
			if (
				resp.status_code
				in RETRY_STATUS_CODES
			):
				sleepSek = min(
					60, 2 ** attempt
				)
				logging.warning(
					"Retry %d/%d",
					attempt + 1,
					MAX_RETRIES,
				)
				time.sleep(sleepSek)
				continue
			resp.raise_for_status()
			return
		except requests.exceptions.Timeout:
			if attempt < MAX_RETRIES - 1:
				time.sleep(2 ** attempt)
				continue
			raise
	raise RuntimeError("PATCH fehlgeschlagen")


def getSiteId(
	hostname: str,
	sitePath: str,
	token: str,
) -> str:
	"""Ermittelt die SharePoint Site-ID."""
	url = (
		"https://graph.microsoft.com/v1.0"
		f"/sites/{hostname}:{sitePath}"
	)
	data = graphGet(url, token)
	return data["id"]


def getListId(
	siteId: str,
	listName: str,
	token: str,
) -> str:
	"""Ermittelt die ID einer SP-Liste."""
	url = (
		"https://graph.microsoft.com/v1.0"
		f"/sites/{siteId}/lists"
		"?$select=id,displayName"
	)
	data = graphGet(url, token)
	for lst in data.get("value", []):
		if lst.get("displayName") == listName:
			return lst["id"]
	raise RuntimeError(
		f"Liste '{listName}' nicht gefunden"
	)


def getListItems(
	siteId: str,
	listId: str,
	token: str,
) -> list:
	"""Holt alle Items einer SP-Liste."""
	url = (
		"https://graph.microsoft.com/v1.0"
		f"/sites/{siteId}/lists"
		f"/{listId}/items?$expand=fields"
	)
	alleItems = []
	while url:
		data = graphGet(url, token)
		items = data.get("value", [])
		alleItems.extend(items)
		url = data.get("@odata.nextLink")
	return alleItems


def updateListItem(
	siteId: str,
	listId: str,
	itemId: str,
	felder: dict,
	token: str,
) -> None:
	"""Aktualisiert Felder eines List-Items."""
	url = (
		"https://graph.microsoft.com/v1.0"
		f"/sites/{siteId}/lists"
		f"/{listId}/items/{itemId}/fields"
	)
	graphPatch(url, token, felder)
