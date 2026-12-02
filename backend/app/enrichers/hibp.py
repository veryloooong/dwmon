import hashlib
from typing import Protocol

import httpx


class EnricherPlugin(Protocol):
    async def lookup_password(self, plaintext: str) -> int | None: ...


class HibpRangeEnricher:
    """Free Have I Been Pwned Pwned Passwords k-anonymity range API client."""

    BASE_URL = "https://api.pwnedpasswords.com/range"

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client

    async def lookup_password(self, plaintext: str) -> int | None:
        if not plaintext:
            return None
        sha1 = hashlib.sha1(plaintext.encode("utf-8")).hexdigest().upper()
        prefix, suffix = sha1[:5], sha1[5:]
        url = f"{self.BASE_URL}/{prefix}"
        headers = {"Add-Padding": "true", "User-Agent": "dwmon-passive-monitor"}

        if self._client is not None:
            resp = await self._client.get(url, headers=headers, timeout=15.0)
        else:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(url, headers=headers)
        resp.raise_for_status()

        for line in resp.text.splitlines():
            if ":" not in line:
                continue
            cand, count_str = line.split(":", 1)
            if cand.strip().upper() == suffix:
                return int(count_str.strip())
        return 0
