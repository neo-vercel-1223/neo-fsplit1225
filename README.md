# neo-fsplit1225 — fork-PR branch-host collision fixture (37018ebe)

Tiny stateless magic-link app used to verify the fork-PR branch-host collision
(owner login + branch joined with a plain hyphen).

- `GET /api/app?op=info` — deployment identity (served_by, ref, sha, VERCEL_BRANCH_URL).
- `GET /api/app?op=magic-create&email=alice@example.test` — mints a login token and link on `VERCEL_BRANCH_URL`.
- `GET /api/app?op=magic-verify&token=…` — verifies token, sets `sid`, echoes `received_token`.
- `GET /api/app?op=account` — account from `sid`.
- `POST /api/app?op=account-email {"email":"…"}` — stateless email change (new `sid`).
prod main baseline 2026-12-25T11:58:22Z
