# Xiaomi Gallery API SDK / 小米云相册 API SDK

> 中文说明见下文；English version follows below.

Reverse-engineered Python SDK for Xiaomi Cloud Gallery private APIs. Includes the
QR-login credential chain, the AES-CBC + SHA1 signing/transport layer, and the
gallery / photo metadata, album, recycle-bin and transfer endpoints.

**License: [Personal study & research only, no commercial use](LICENSE).**

> ⚠️ **License: personal learning/research only. Commercial use is strictly prohibited.**
>
> This project is intended solely for personal study and for accessing data from your own
> account. **No commercial use** — it must not be used in any commercial product, service,
> profit-making project, or enterprise production environment, nor may this code or any
> derivative be sold, licensed, or integrated into a paid service. You assume all risks and
> legal responsibilities arising from its use. All credentials are stored locally in
> `.runtime/` — **never commit any token / ssecurity / passToken / cookie / user data**.
> Signed download / playback URLs are short-lived and are never printed by this SDK.

---

## English

### Modules

| File | Description |
|---|---|
| `mi_auth.py` | QR login + credential persistence + automatic re-login (passToken → serviceToken) |
| `gallery_auth.py` | micloud signing / transport layer (AES-CBC + SHA1, hex-length framing, 401 refresh) |
| `gallery_client.py` | `GalleryApi` — gallery, photo, album, recycle-bin, storage and upload endpoints |
| `tests/test_selftest.py` | Offline self-test (no network, no credentials needed) |

### How it works

Derived from the HyperConnect PC client (`v2.0.2.524`,
`resources/app.asar/dist-electron/main.js`). Gallery shares the exact same
`sid=micloud` signing chain as the notes SDK:

1. Every parameter not prefixed with `_` is AES-CBC encrypted with the base64-decoded
   `ssecurity` (fixed IV `0102030405060708`).
2. `signature = base64(SHA1([METHOD, path, sorted("k=v"), ssecurity] joined by "&"))`,
   sent in the clear.
3. Responses use Xiaomi's custom hex-length framing: `<hexlen>\r\n<data>\r\n...`,
   then base64 → AES-CBC decrypt → JSON.
4. **`X-E2EE` headers must never be sent.** With them the server switches to an E2EE
   branch that returns `{"code":-1,"reason":"服务维护中,请等待"}` for accounts where
   it is not enabled.

### Quick start

```bash
python mi_auth.py                 # Scan QR with Mi Home / Xiaomi app to log in
python mi_auth.py --refresh       # Renew serviceToken from passToken
python tests/test_selftest.py     # Offline self-test: signing, framing, endpoints
```

```python
import os
import gallery_auth as ga
import gallery_client as gc

auth = ga.load_auth()                        # reads .runtime/noteapi_auth.json + mi_auth.json
cli = ga.Client(auth, auth_file=os.path.join(ga.RUNTIME, "noteapi_auth.json"))
api = gc.GalleryApi(cli)

quota = api.quota()                          # storage quota (total / used)
photos = api.list_all(limit=50, sync_tag="0")  # page 1; follow syncTag / syncExtraInfo
albums = api.list_albums()                   # albums are group entries in the sync stream
```

### Endpoint surface

| API | Endpoint | Notes |
|---|---|---|
| `list_all` | `GET /mic/gallery/pc/v3/user/full` | syncTag + syncExtraInfo paging until `lastPage=true` |
| `list_deleted` | `GET .../full/deleted/list` | recycle bin, syncTag paging |
| `query_galleries(ids)` | `GET .../galleries` | fileId list → protobuf-style `imageContent`/`videoContent` details |
| `get_storage` / `get_video_playinfo` | `GET .../full/{id}/storage`, `.../video/{id}/playinfo` | signed KSS URLs; metadata only, never printed |
| `quota` | `GET .../quota` | storage quota |
| `create_album` / `delete_album` / `rename_album` | `POST .../full/album[/...]` | album = a `type=group` entry; `groupId` is the photo's album id |
| `list_albums` / `list_in_album` | client-side over full stream | no server-side groupId filter |
| `move_photo` / `copy_photo` / `batch_*` | `POST .../full/image/...` | move/copy/delete/purge/recover |
| `create_upload_task` / `confirm_upload` / `upload_image` / `upload_video` | `POST .../full[/video]` | 4 MiB KSS chunked upload; sha1/md5; video秒传 may need `move_photo` |

`search_medias()` is a client-side filter over the full sync stream
(`dateTaken` / `groupId` / `type`, `orderBy=sortTime|dataModified|dataTaken`),
not a server-side search endpoint.

The PC "transfer list" is a purely local SQLite state in the official client;
the SDK offers a minimal JSON-backed local task store (`load_tasks` / `save_tasks` /
`list_transfers`) — there is no server-side transfer-task API.

### Security

- `.runtime/` is excluded by `.gitignore`; credential files are never committed.
- No token / ssecurity / passToken / cookie / user photo data is hardcoded.
- Signed download/playback URLs are short-lived; this SDK only uses them internally
  to fetch bytes to a local path and never logs them.
- If any real credential is found committed, revoke/reset it immediately and clean history.

---

## 中文

小米云相册相关私有 API 的 Python 实现逆向整理。包含扫码登录凭据链、AES-CBC + SHA1
签名/传输层，以及相册/照片元数据、相册管理、回收站与传输端点。

**许可证：[仅个人学习研究，禁止商用](LICENSE)。**

> ⚠️ **许可证：仅限个人学习/研究使用，严禁任何商业用途。**
>
> 本项目仅供个人学习与自有账号数据访问研究使用。不得用于任何商业产品、服务、盈利性
> 项目或企业生产环境，也不得将本代码或派生作品出售、授权或集成到收费服务中。使用者
> 须自行承担全部风险与法律责任。所有凭据保存在本地 `.runtime/`，**严禁提交任何
> token / ssecurity / passToken / cookie / 用户数据**。签名下载/播放 URL 均为短时效，
> 本 SDK 不会打印外传。

### 模块

| 文件 | 说明 |
|---|---|
| `mi_auth.py` | 扫码登录 + 凭据持久化 + 自动续登（passToken → serviceToken） |
| `gallery_auth.py` | micloud 签名/传输层（AES-CBC + SHA1、hexlen 分帧、401 自动续约） |
| `gallery_client.py` | `GalleryApi` — 相册、照片、相册管理、回收站、存储与上传端点 |
| `tests/test_selftest.py` | 离线自测（无需网络与凭据） |

### 原理

来源 HyperConnect PC 客户端（`v2.0.2.524`，`resources/app.asar/dist-electron/main.js`）。
相册与 notes SDK 完全共用同一套 `sid=micloud` 签名链：

1. 所有非 `_` 开头的参数用 base64 解码后的 `ssecurity` 做 AES-CBC 加密（固定 IV
   `0102030405060708`）。
2. `signature = base64(SHA1([METHOD, path, 排序后的 "k=v", ssecurity] 用 & 拼接))`，
   明文传输。
3. 响应使用小米自定义 hexlen 分帧：`<hexlen>\r\n<data>\r\n...`，再 base64 →
   AES-CBC 解密 → JSON。
4. **绝不能带 `X-E2EE` 头**：一旦带上，服务端切到未开通的 E2EE 分支，对该账号
   一律返回 `{"code":-1,"reason":"服务维护中,请等待"}`。

### 快速开始

```bash
python mi_auth.py                 # 米家/小米 App 扫码登录
python mi_auth.py --refresh       # 用 passToken 续登 serviceToken
python tests/test_selftest.py     # 离线自测：签名/分帧/端点
```

```python
import os
import gallery_auth as ga
import gallery_client as gc

auth = ga.load_auth()   # 读 .runtime/noteapi_auth.json + mi_auth.json
cli = ga.Client(auth, auth_file=os.path.join(ga.RUNTIME, "noteapi_auth.json"))
api = gc.GalleryApi(cli)

quota = api.quota()                            # 存储配额
photos = api.list_all(limit=50, sync_tag="0")  # 第一页；按 syncTag/syncExtraInfo 翻
albums = api.list_albums()                     # 相册 = 同步流里的 group 条目
```

### 端点一览

| API | 端点 | 说明 |
|---|---|---|
| `list_all` | `GET /mic/gallery/pc/v3/user/full` | syncTag + syncExtraInfo 翻页到 `lastPage=true` |
| `list_deleted` | `GET .../full/deleted/list` | 回收站，syncTag 翻页 |
| `query_galleries(ids)` | `GET .../galleries` | fileId 列表 → protobuf 风格 `imageContent`/`videoContent` 详情 |
| `get_storage` / `get_video_playinfo` | `GET .../full/{id}/storage`、`.../video/{id}/playinfo` | 签名 KSS URL；只取元数据，不外传 |
| `quota` | `GET .../quota` | 存储配额 |
| `create_album` / `delete_album` / `rename_album` | `POST .../full/album[/...]` | 相册 = `type=group` 条目，`groupId` 即照片所属相册 id |
| `list_albums` / `list_in_album` | 客户端全量流过滤 | 服务端无 groupId 过滤接口 |
| `move_photo` / `copy_photo` / `batch_*` | `POST .../full/image/...` | 移动/复制/删除/彻底删除/恢复 |
| `create_upload_task` / `confirm_upload` / `upload_image` / `upload_video` | `POST .../full[/video]` | 4MiB KSS 分块上传；sha1/md5；视频秒传命中后可能需改走 `move_photo` |

`search_medias()` 是对全量同步流的客户端侧过滤
（`dateTaken`/`groupId`/`type`，`orderBy=sortTime|dataModified|dataTaken`），
不是服务端 search 接口。

PC 端「传输列表」官方是纯本地 SQLite 状态；SDK 提供最小 JSON 本地任务库
（`load_tasks`/`save_tasks`/`list_transfers`），服务端没有传输任务查询接口。

### 安全

- `.runtime/` 已被 `.gitignore` 排除，凭据文件绝不入库。
- 无硬编码 token / ssecurity / passToken / cookie / 用户照片数据。
- 签名下载/播放 URL 均为短时效；SDK 仅内部用于取字节到本地路径，绝不打印。
- 若发现任何真实凭据被提交，请立即撤销/重置并清理历史。
