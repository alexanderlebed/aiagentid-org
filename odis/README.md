# odis — the open format of a ZEQ export, kept apart from ZEQ

A copy of what anyone needs to check and bring back a ZEQ export file without ZEQ's own servers,
kept here — on GitHub, away from zeq.mobi — so it stays if ZEQ is gone.
The originals are at https://zeq.mobi/restore/; every export file also carries them inside (its `odis` section).

- `odis-0.2.html` — the format since 10 December 2026: sections hashed in RFC 8785 (JCS) canonical form.
- `odis-0.2-vectors.json` — test vectors: inputs, exact canonical bytes and SHA-256, RFC 8785's own examples among them.
- `odis-0.1.html`, `odis-0.1-vectors.json` — the first version (8 December 2026), still valid for files written in it.
- `zeq-recover.py` — one Python file, standard library only: `python3 zeq-recover.py EXPORT.json --check` (exit 0: intact and signed by ZEQ).
- ZEQ's public key: `../keys/zeq-export-ed25519.txt` (Ed25519 `U8cDawmWFlIYb5OIPRp0/mKMaZ1bSHzBhCnPQMYxWHU=`), also in DNS: `TXT _odis-key.zeq.mobi`.

SHA-256 of these files when they were placed here:

```
7fc9b5c7625dbd00baebaf183f07afa638893a9538eacbdf0d9e160061991728  odis-0.2.html
c892eff675e478dcc0ca6f249a59a00bcb23211b6f7e7120f818af6959050ddd  odis-0.2-vectors.json
8b69d42b86d927cf50273981c18308887420245de356c01293c1a1f51cd66c60  odis-0.1.html
88d04e36c0be7cbcba9293d0d07ba96a91881acb04ec3f074dcb249443a87c2e  odis-0.1-vectors.json
db6473ed4e5fa91cb64b29a8b98edacd6c56a02da3b356779457ce9f90b9687f  zeq-recover.py
```
