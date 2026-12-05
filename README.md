# Xiaomi Gallery Private API SDK

[![License: personal study only](LICENSE)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](https://github.com/MYHealer/xiaomi-gallery-sdk/pulls)

A reverse-engineered Python SDK for Xiaomi Cloud Gallery's private APIs — the `sid=micloud` surface behind the PC client. It bundles the QR-login credential chain, the AES-CBC + SHA1 signing/transport layer, and gallery / photo metadata, album, recycle-bin and transfer helpers.

> **Personal / research project only. Not affiliated with or endorsed by Xiaomi. Commercial use is prohibited.** Use it only with an account you own. You accept all risks and responsibilities.

The documentation layout follows [python-miio](https://github.com/rytilahti/python-miio). This is **not** an official SDK and not a general Xiaomi cloud client: it focuses on the gallery service only.

## Table of contents

- [What this is, and what it is not](#what-this-is-and-what-it-is-not)
- [Installation](#installation)
- [Authentication (QR login)](#authentication-qr-login)
- [Quick start](#quick-start)
- [API surface](#api-surface)
  - [Sync stream and paging](#sync-stream-and-paging)
  - [Albums](#albums)
  - [Download and video metadata](#download-and-video-metadata)
  - [Upload](#upload)
  - [Local transfer tasks](#local-transfer-tasks)
- [How it works](#how-it-works)
- [Security](#security)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)
- [Related projects](#related-projects)
- [中文说明](#中文说明)

## What this is, and what it is not

**It is:**

- A micloud client that derives all credentials from a one-time QR login with your own account.
- A signing/transport layer matching the HyperConnect PC client: AES-CBC parameters, SHA1 signature and Xiaomi's hex-length response framing.
- Helpers for the gallery sync stream, photo/video details, albums, recycle bin and KSS upload/download.
- An offline self-test that needs no network and no credentials.

**It is not:**

- An official Xiaomi SDK, and not a replacement for the Mi Home / Gallery app.
- A credential store for other people's accounts or a tool for bulk-scraping other people's photos.
- A general-purpose cloud-drive client; there is no server-side "transfer task" API.

## Installation

Python 3.9 or newer is required. The transport layer uses the `cryptography` package for AES-CBC.

```bash
git clone https://github.com/MYHealer/xiaomi-gallery-sdk.git
cd xiaomi-gallery-sdk
python -m pip install cryptography
```

No account data is needed to install or to run the offline self-test.

## Authentication (QR login)

All credentials come from a one-time QR login with your own Mi Home / Xiaomi account. Nothing is copied from a browser or hardcoded.

```bash
python mi_auth.py
```

Open the QR URL printed by the command (or scan it with the Mi Home / Xiaomi app) and confirm within the displayed window. On success the credentials are written to `.runtime/mi_auth.json`, which is excluded by `.gitignore`.

Useful follow-up commands:

```bash
python mi_auth.py --status    # show which fields are set and when they expire (never prints secrets)
python mi_auth.py --refresh   # exchange a still-valid passToken for a fresh serviceToken
python mi_auth.py --ensure    # refresh only if the cached token is close to expiry
```

`gallery_auth.load_auth()` merges `.runtime/noteapi_auth.json` (micloud token / `ssecurity`) with `.runtime/mi_auth.json` (passToken / deviceId / serviceToken / cUserId) and verifies the `userId` matches. If `passToken` is missing, 401 auto-refresh will not work — log in again.

## Quick start

```python
import os
import gallery_auth as ga
import gallery_client as gc

auth = ga.load_auth()
cli = ga.Client(auth, auth_file=os.path.join(ga.RUNTIME, "noteapi_auth.json"))
api = gc.GalleryApi(cli)

quota = api.quota()                             # {"total": ..., "used": ...}
photos = api.list_all(limit=50, sync_tag="0")   # page 1; follow syncTag / syncExtraInfo
albums = api.list_albums()                      # group entries from the full sync stream
```

The same objects are available directly from the command line in `mi_auth.py`; the `GalleryApi` class is the intended integration surface.

## API surface

| Method | Endpoint | Purpose |
|---|---|---|
| `list_all` | `GET /mic/gallery/pc/v3/user/full` | full sync stream; `syncTag` + `syncExtraInfo` until `lastPage=true` |
| `list_deleted` | `GET .../full/deleted/list` | recycle bin, syncTag paging |
| `query_galleries(ids)` | `GET .../galleries` | fileId list → protobuf-style `imageContent` / `videoContent` |
| `get_storage` / `get_video_playinfo` | `GET .../full/{id}/storage`, `.../video/{id}/playinfo` | signed KSS URLs, metadata only |
| `quota` | `GET .../quota` | storage quota |
| `create_album` / `delete_album` / `rename_album` | `POST .../full/album[/...]` | album management |
| `move_photo` / `copy_photo` / `batch_*` | `POST .../full/image/...` | move / copy / delete / purge / recover |
| `create_upload_task` / `confirm_upload` / `upload_image` / `upload_video` | `POST .../full[/video]` | 4 MiB KSS chunked upload |

### Sync stream and paging

`list_all()` pages the `/full` stream with `syncTag` and `syncExtraInfo`; stop when `lastPage=true`. `search_medias()` is a **client-side** filter over that stream (`dateTaken` / `groupId` / `type`, `orderBy=sortTime|dataModified|dataTaken`), not a server-side search endpoint.

### Albums

An album is a `type=group` entry in the sync stream; `groupId` on a photo is its album id. `list_albums()` and `list_in_album()` are client-side filters over the full stream — there is no server-side groupId filter.

### Download and video metadata

`get_storage()` and `get_video_playinfo()` return signed KSS URLs. This SDK uses them internally to fetch bytes to a local path with `download_to()` (whole-file overwrite with per-block verification) and only exposes `sha1_head`; it never logs or prints the signed URLs.

### Upload

`upload_image()` / `upload_video()` use a 4 MiB chunked KSS flow: `create_upload_task` → `upload_block_chunk` → `confirm_upload`, with sha1/md5 digests. A video instant-upload hit may need `move_photo()` to place the entry correctly.

### Local transfer tasks

The PC "transfer list" is local SQLite state in the official client. This SDK offers a minimal JSON-backed task store (`load_tasks` / `save_tasks` / `upsert_task` / `list_transfers` / `clear_transfer_tasks`). There is no server-side transfer-task API.

## How it works

Derived from the HyperConnect PC client (`v2.0.2.524`, `resources/app.asar/dist-electron/main.js`). Gallery shares the exact same `sid=micloud` chain as the notes SDK:

1. Every parameter not prefixed with `_` is AES-CBC encrypted with the base64-decoded `ssecurity` (fixed IV `0102030405060708`).
2. `signature = base64(SHA1([METHOD, path, sorted("k=v"), ssecurity] joined by "&"))`, sent in the clear.
3. Responses use Xiaomi's hex-length framing: `<hexlen>\r\n<data>\r\n...`, then base64 → AES-CBC decrypt → JSON.
4. **Never send an `X-E2EE` header.** Accounts without E2EE provisioning switch to an unconfigured branch and answer `{"code":-1,"reason":"服务维护中,请等待"}`. The bundled client never sends that header.

## Security

- No real token, `ssecurity`, `passToken`, cookie, user id, device id, user path or photo data is present in the source. Credentials live only in `.runtime/`, excluded by `.gitignore`.
- Only your own account should be used. Treat `.runtime/mi_auth.json` and `.runtime/noteapi_auth.json` like passwords: do not share or commit them.
- Signed download / playback URLs are short-lived and are never printed.
- If a real credential is ever committed, revoke/reset it immediately and clean the git history.

Out of scope by design: scraping other accounts, general cloud-drive features, and server-side transfer tasks.

## Testing

An offline self-test needs no network and no credentials. It checks signing, hex-length framing and endpoint construction without touching the network.

```bash
python tests/test_selftest.py
# ALL OK (offline)
```

## Troubleshooting

**`no credentials` / QR login required** — run `python mi_auth.py` and scan the QR code with the Mi Home / Xiaomi app.

**`401` after login** — `passToken` may be missing from `.runtime/noteapi_auth.json`; 401 auto-refresh cannot work without it. Log in again.

**`{"code":-1,"reason":"服务维护中,请等待"}`** — an `X-E2EE` header is reaching the server. Remove it; the bundled client never sends it.

**`search_medias()` returns fewer results than expected** — it filters the full sync stream client-side; page through the whole stream first.

**`ERR_BLOCK_CORRUPTED` on upload** — blocks must be RC4-encrypted with `secure_key` before `upload_block_chunk`.

## Contributing

Issues and pull requests are welcome. Please keep changes scoped to the gallery surface: no new credential storage, no other people's account data, and never add an `X-E2EE` header. Run `python tests/test_selftest.py` before opening a PR.

## License

Personal study & research only, no commercial use. See [LICENSE](LICENSE).

## Related projects

- [xiaoai-asr-sdk](https://github.com/MYHealer/xiaoai-asr-sdk) — ASR `rpcproxy` endpoints on the anonymous DAA auth chain.
- [xiaomi-notes-sdk](https://github.com/MYHealer/xiaomi-notes-sdk) — notes / todos / folders on the same micloud chain.
- [xiaomi-recorder-sdk](https://github.com/MYHealer/xiaomi-recorder-sdk) — recorder cloud sync stream / KSS RC4 download.
- [xiaoai-mcp-sdk](https://github.com/MYHealer/xiaoai-mcp-sdk) — read-first MCP server for the miclaw agent-api.
- [python-miio](https://github.com/rytilahti/python-miio) — Python library and CLI for Xiaomi smart appliances.

---

## 中文说明

小米云相册私有 API 的 Python 逆向 SDK：扫码登录凭据链、AES-CBC + SHA1 签名/传输层，以及相册/照片元数据、相册管理、回收站与上传端点。

**仅个人学习研究，非小米官方项目，禁止商用；请只使用自己的账号，风险自负。**

### 安装

需要 Python 3.9+，传输层依赖 `cryptography`：

```bash
git clone https://github.com/MYHealer/xiaomi-gallery-sdk.git
cd xiaomi-gallery-sdk
python -m pip install cryptography
```

### 登录

所有凭据来自一次性扫码登录，不硬编码、不从浏览器复制：

```bash
python mi_auth.py                 # 米家/小米 App 扫码登录
python mi_auth.py --status        # 查看字段是否设置与过期时间（不打印密钥）
python mi_auth.py --refresh       # 用 passToken 换新 serviceToken
python mi_auth.py --ensure        # 临期才刷新
```

`gallery_auth.load_auth()` 会合并 `.runtime/noteapi_auth.json`（micloud token / `ssecurity`）与 `.runtime/mi_auth.json`（passToken / deviceId / serviceToken / cUserId）并校验 `userId`。缺 `passToken` 时 401 自动续登不可用。

### 快速开始

```python
import os
import gallery_auth as ga
import gallery_client as gc

auth = ga.load_auth()
cli = ga.Client(auth, auth_file=os.path.join(ga.RUNTIME, "noteapi_auth.json"))
api = gc.GalleryApi(cli)

quota = api.quota()                             # 存储配额
photos = api.list_all(limit=50, sync_tag="0")   # 第一页；按 syncTag/syncExtraInfo 翻页
albums = api.list_albums()                      # 相册 = 同步流里的 group 条目
```

### 端点与关键行为

- `list_all`：`GET /mic/gallery/pc/v3/user/full`，`syncTag` + `syncExtraInfo` 翻页到 `lastPage=true`。
- `list_deleted`：回收站；`query_galleries(ids)`：fileId → protobuf 风格 `imageContent`/`videoContent`。
- `get_storage` / `get_video_playinfo`：签名 KSS URL 短时效；SDK 只在内部用于取字节到本地，绝不打印。
- 相册 = `type=group` 条目，照片的 `groupId` 即所属相册 id；`list_albums` / `list_in_album` 是客户端全量流过滤，服务端无 groupId 过滤接口。
- `search_medias()` 是全量流的客户端过滤（`dateTaken`/`groupId`/`type`，`orderBy=sortTime|dataModified|dataTaken`），不是服务端 search。
- 上传为 4 MiB KSS 分块：`create_upload_task` → `upload_block_chunk` → `confirm_upload`，带 sha1/md5；视频秒传命中后可能需 `move_photo`。
- PC 端「传输列表」官方为本地 SQLite 状态；SDK 提供最小 JSON 本地任务库（`load_tasks`/`save_tasks`/`list_transfers`），服务端没有传输任务 API。

### 原理

来源 HyperConnect PC 客户端（`v2.0.2.524`）。相册与 notes SDK 共用同一套 `sid=micloud` 签名链：

1. 所有非 `_` 开头的参数用 base64 解码后的 `ssecurity` 做 AES-CBC 加密（固定 IV `0102030405060708`）。
2. `signature = base64(SHA1([METHOD, path, 排序后的 "k=v", ssecurity] 用 & 拼接))`，明文传输。
3. 响应使用小米自定义 hexlen 分帧：`<hexlen>\r\n<data>\r\n...`，再 base64 → AES-CBC 解密 → JSON。
4. **绝不能带 `X-E2EE` 头**：未开通 E2EE 的账号会切到未配置分支并返回 `{"code":-1,"reason":"服务维护中,请等待"}`。

### 安全

- 源码不含任何 token / ssecurity / passToken / cookie / 用户 ID / 设备 ID / 用户路径 / 照片数据；凭据只在 `.runtime/`（已被 `.gitignore` 排除）。
- 只用自有账号；凭据文件按密码对待，不要分享或提交。
- 若不慎提交真实凭据，立即撤销/重置并清理 git 历史。

### 自测

```bash
python tests/test_selftest.py      # 离线，无需网络与凭据
```

### 许可

仅个人学习研究，禁止商用，详见 [LICENSE](LICENSE)。
