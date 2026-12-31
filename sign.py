"""Signs sources.txt into catalog.json, which the HAWAR app reads."""
import base64, datetime, hashlib, json, os, sys
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sources, seen = [], set()
for number, line in enumerate(open("sources.txt", encoding="utf-8"), 1):
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    name, bar, url = line.rpartition("|")
    url = url.strip()
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or any(c.isspace() for c in url):
        sys.exit(f"sources.txt line {number}: a plain https:// link is needed")
    if url in seen:
        continue
    seen.add(url)
    sources.append({"id": hashlib.sha256(url.encode()).hexdigest()[:12],
                    "name": name.strip()[:60] or parts.hostname, "url": url, "country": "",
                    "priority": len(sources), "protocols": [], "status": "unchecked"})
if len(sources) > 100:
    sys.exit("at most 100 links")

now = datetime.datetime.now(datetime.timezone.utc)
stamp = lambda moment: moment.strftime("%Y-%m-%dT%H:%M:%SZ")
payload = json.dumps({"format": "hawar-free-catalog", "formatVersion": 2, "version": int(now.timestamp()),
                      "published": stamp(now), "expires": stamp(now + datetime.timedelta(days=90)),
                      "sources": sources}, ensure_ascii=False, separators=(",", ":")).encode()
key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(os.environ["HAWAR_CATALOG_SIGNING_KEY"].strip()))
with open("catalog.json", "w") as out:
    json.dump({"payload": base64.b64encode(payload).decode(),
               "signature": base64.b64encode(key.sign(payload)).decode()}, out)
print(f"{len(sources)} links signed")
