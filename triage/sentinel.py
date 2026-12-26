"""Small Microsoft Sentinel REST client (no SDK beyond azure-identity for the token)."""
from __future__ import annotations

import os
import uuid

import requests

ARM = "https://management.azure.com"
API_VERSION = "2023-11-01"
LOGS_API = "https://api.loganalytics.io/v1/workspaces/{workspace_id}/query"


def _credential():
    # Imported here so offline mode and tests work without azure-identity installed
    from azure.identity import DefaultAzureCredential

    return DefaultAzureCredential(exclude_interactive_browser_credential=False)


class SentinelClient:
    """Talks to one Sentinel workspace. Auth comes from `az login` or a CI service principal."""

    def __init__(self, subscription_id: str, resource_group: str, workspace: str, credential=None):
        self.base = (
            f"{ARM}/subscriptions/{subscription_id}/resourceGroups/{resource_group}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{workspace}"
            f"/providers/Microsoft.SecurityInsights"
        )
        self._cred = credential or _credential()
        self._tokens: dict[str, str] = {}

    @classmethod
    def from_env(cls) -> SentinelClient:
        missing = [v for v in ("AZURE_SUBSCRIPTION_ID", "SOCLAB_RESOURCE_GROUP", "SOCLAB_WORKSPACE") if not os.getenv(v)]
        if missing:
            raise SystemExit(f"Set these environment variables first: {', '.join(missing)} (see .env.example)")
        return cls(os.environ["AZURE_SUBSCRIPTION_ID"], os.environ["SOCLAB_RESOURCE_GROUP"], os.environ["SOCLAB_WORKSPACE"])

    def _headers(self, scope: str = f"{ARM}/.default") -> dict:
        if scope not in self._tokens:
            self._tokens[scope] = self._cred.get_token(scope).token
        return {"Authorization": f"Bearer {self._tokens[scope]}", "Content-Type": "application/json"}

    def _url(self, path: str) -> str:
        return f"{self.base}/{path}?api-version={API_VERSION}"

    def _check(self, resp: requests.Response) -> dict:
        if resp.status_code >= 400:
            raise RuntimeError(f"{resp.request.method} {resp.url} -> {resp.status_code}: {resp.text[:500]}")
        return resp.json() if resp.content else {}

    # --- analytics rules -------------------------------------------------
    def put_alert_rule(self, rule_guid: str, body: dict) -> dict:
        resp = requests.put(self._url(f"alertRules/{rule_guid}"), headers=self._headers(), json=body, timeout=60)
        return self._check(resp)

    def delete_alert_rule(self, rule_guid: str) -> None:
        resp = requests.delete(self._url(f"alertRules/{rule_guid}"), headers=self._headers(), timeout=60)
        self._check(resp)

    # --- incidents -------------------------------------------------------
    def list_incidents(self, status: str = "New", top: int = 10) -> list[dict]:
        url = self._url("incidents")
        params = {
            "$filter": f"properties/status eq '{status}'",
            "$orderby": "properties/createdTimeUtc desc",
            "$top": str(top),
        }
        resp = requests.get(url, headers=self._headers(), params=params, timeout=60)
        return self._check(resp).get("value", [])

    def incident_alerts(self, incident_name: str) -> list[dict]:
        resp = requests.post(self._url(f"incidents/{incident_name}/alerts"), headers=self._headers(), timeout=60)
        return self._check(resp).get("value", [])

    def incident_entities(self, incident_name: str) -> list[dict]:
        resp = requests.post(self._url(f"incidents/{incident_name}/entities"), headers=self._headers(), timeout=60)
        return self._check(resp).get("entities", [])

    def add_comment(self, incident_name: str, message: str) -> dict:
        comment_id = str(uuid.uuid4())
        resp = requests.put(
            self._url(f"incidents/{incident_name}/comments/{comment_id}"),
            headers=self._headers(),
            json={"properties": {"message": message}},
            timeout=60,
        )
        return self._check(resp)


def query_logs(workspace_customer_id: str, kql: str, timespan: str | None = None, credential=None) -> list[dict]:
    """Run a KQL query through the Log Analytics query API and return rows as dicts."""
    cred = credential or _credential()
    token = cred.get_token("https://api.loganalytics.io/.default").token
    body: dict = {"query": kql}
    if timespan:
        body["timespan"] = timespan
    resp = requests.post(
        LOGS_API.format(workspace_id=workspace_customer_id),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        json=body,
        timeout=120,
    )
    if resp.status_code >= 400:
        raise RuntimeError(f"Log query failed {resp.status_code}: {resp.text[:500]}")
    table = resp.json()["tables"][0]
    cols = [c["name"] for c in table["columns"]]
    return [dict(zip(cols, row, strict=True)) for row in table["rows"]]
