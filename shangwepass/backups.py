"""Nightly database backups, kept in the private "backups" storage bucket for 30 days.

Each backup is one gzipped JSON file with every row of every table (supabase/protect.sql,
backup_snapshot) plus the organizer accounts. Only the server's secret key can read the bucket;
platform admins download files through /admin/backups/<name>.
"""
import gzip
import json
import logging
import re
from datetime import datetime, timedelta, timezone

from . import db
from .covers import _storage_headers

log = logging.getLogger("shangwepass.backups")

BUCKET = "backups"
KEEP_DAYS = 30
NAME = re.compile(r"^shangwepass-(\d{4}-\d{2}-\d{2})-(\d{4})\.json\.gz$")


async def run(force: bool = False) -> str:
    """Takes a backup if the last one is 20+ hours old (or force), then removes ones older than
    30 days. Returns "done", "too_soon" or "failed". Never raises."""
    try:
        claim = ("backup_manual", "1 minute") if force else ("backup", "20 hours")
        if not await db.rpc("claim_job", {"p_name": claim[0], "p_every": claim[1]}, admin=True):
            return "too_soon"
        snapshot = await db.rpc("backup_snapshot", {}, admin=True)
        data = gzip.compress(json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode())
        name = f"shangwepass-{datetime.now(timezone.utc):%Y-%m-%d-%H%M}.json.gz"
        res = await db.client().post(f"/storage/v1/object/{BUCKET}/{name}", content=data,
                                     headers={**_storage_headers(), "Content-Type": "application/gzip",
                                              "x-upsert": "true"})
        db._raise(res)
        log.info("Backup %s saved (%d KB)", name, len(data) // 1024)
        await prune()
        return "done"
    except Exception as e:  # noqa: BLE001 - a failed backup must never break the request that triggered it
        log.error("Backup failed: %s", e.message if isinstance(e, db.DBError) else type(e).__name__)
        return "failed"


async def list_files() -> list[dict]:
    """Newest first: [{"name", "size", "created_at"}]."""
    res = await db.client().post(f"/storage/v1/object/list/{BUCKET}", headers=_storage_headers(),
                                 json={"prefix": "", "limit": 200, "offset": 0,
                                       "sortBy": {"column": "name", "order": "desc"}})
    db._raise(res)
    return [{"name": f["name"], "size": (f.get("metadata") or {}).get("size") or 0,
             "created_at": f.get("created_at")}
            for f in res.json() if NAME.match(f.get("name") or "")]


async def prune() -> None:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d")
    old = [f["name"] for f in await list_files() if NAME.match(f["name"]).group(1) < cutoff]
    if old:
        res = await db.client().request("DELETE", f"/storage/v1/object/{BUCKET}", headers=_storage_headers(),
                                        json={"prefixes": old})
        db._raise(res)
        log.info("Removed %d old backup(s)", len(old))


async def download(name: str) -> bytes | None:
    if not NAME.match(name):
        return None
    res = await db.client().get(f"/storage/v1/object/{BUCKET}/{name}", headers=_storage_headers())
    if res.status_code in (400, 404):
        return None
    db._raise(res)
    return res.content
