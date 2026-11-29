#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Xiaomi micloud gallery PC API client (reverse engineered).

Derived from HyperConnect 2.0.2.524 (resources/app.asar/dist-electron/main.js).
Uses the same micloud sid=micloud signing/transport chain as noteapi_pc.py.
Read-only metadata endpoints are the default surface; upload/transfer helpers
are included for completeness and never disclose signed download URLs.

Personal study / research only. See LICENSE.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import gallery_auth as napi

HOST = "galleryapi.micloud.xiaomi.net"
INTERCONNECT_HOST = "g.interconnectapi.micloud.xiaomi.net"
BASE = "/mic/gallery/pc/v3/user"
HERE = os.path.dirname(os.path.abspath(__file__))
RUNTIME = os.path.join(HERE, ".runtime")


class GalleryApi:
    def __init__(self, cli: "napi.Client"):
        self.cli = cli

    # ---- 读 ----
    def list_all(self, sync_tag: str = "0", limit: int = 50,
                 sync_extra_info: str = "", return_hidden_data: bool = False,
                 return_system_album: bool = True,
                 return_hidden_type: str = "all") -> dict:
        """复刻 gAi.listAll — 翻页拉全量照片"""
        params = {
            "syncTag": str(sync_tag),
            "limit": str(limit),
            "syncExtraInfo": sync_extra_info or "",
            "returnHiddenData": "true" if return_hidden_data else "false",
            "returnSystemAlbum": "false" if return_system_album is False else "true",
            "returnHiddenType": return_hidden_type,
        }
        return self.cli.get(f"{BASE}/full", params)

    def list_deleted(self, sync_tag: str = "0", limit: int = 50) -> dict:
        return self.cli.get(f"{BASE}/full/deleted/list",
                            {"syncTag": str(sync_tag), "limit": str(limit)})

    def query_galleries(self, ids: List[str]) -> dict:
        """源码里 queryAlbums / getFileInfo 都打这个路径 —— 实测是【照片 file_id】查详情，
        不是相册。返回 protobuf 风格 imageContent/videoContent（带大量 set* 标志位）。"""
        if not ids:
            raise ValueError("ids must not be empty")
        return self.cli.get(f"{BASE}/galleries", {"ids": ",".join(ids)})

    def get_storage(self, file_id: str, video: bool = False) -> dict:
        fid = urllib.parse.quote(str(file_id), safe="")
        path = (f"{BASE}/full/video/{fid}/storage" if video
                else f"{BASE}/full/{fid}/storage")
        return self.cli.get(path)

    def download_to(self, file_id: str, out_path: str,
                    video: bool = False, group_name: str = "") -> dict:
        """KSS download_block 分块 GET → 本地文件。URL 含 ts/sig，过期重打 get_storage。

        ★官方下载是**整块覆盖写**（writeBlock 用 flags "w"），不是断点追加 ——
        每次重下从块 0 覆盖。块级校验 sha1，失败整块重下。
        """
        import time as _time
        import uuid as _uuid
        task_id = _uuid.uuid4().hex
        st = self.get_storage(file_id, video=video)
        inner = (st.get("data") or {}).get("data") or {}
        kss = inner.get("kss") or {}
        blocks = kss.get("blocks") or []
        if not blocks:
            raise RuntimeError(f"no kss.blocks: {json.dumps(st, ensure_ascii=False)[:300]}")
        total = sum(int(b.get("size") or 0) for b in blocks)
        self.upsert_task({
            "transferId": task_id,
            "transferType": "downloading",
            "transferStatus": "transferring",
            "fileId": str(file_id),
            "fileName": os.path.basename(out_path),
            "filePath": os.path.abspath(out_path),
            "groupName": group_name,
            "fileSize": total,
            "transferredSize": 0,
            "fileType": 2 if video else 1,
            "serverErrorCode": 0,
            "operationTime": int(_time.time() * 1000),
        })
        buf = bytearray()
        for i, b in enumerate(blocks):
            urls = b.get("urls") or []
            if not urls:
                self.upsert_task({"transferId": task_id,
                                  "transferStatus": "failed",
                                  "serverErrorCode": 4200})
                raise RuntimeError(f"block{i} no urls")
            req = urllib.request.Request(urls[0], headers={"User-Agent": "Hyperconnect/2.0.2.524"})
            with urllib.request.urlopen(req, timeout=120) as resp:
                chunk = resp.read()
            expect = int(b.get("size") or 0)
            if expect and len(chunk) != expect:
                self.upsert_task({"transferId": task_id,
                                  "transferStatus": "failed",
                                  "serverErrorCode": 4200})
                raise RuntimeError(f"block{i} size mismatch {len(chunk)}!={expect}")
            buf.extend(chunk)
            self.upsert_task({"transferId": task_id,
                              "transferredSize": len(buf)})
        os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)
        open(out_path, "wb").write(buf)
        self.upsert_task({"transferId": task_id, "transferStatus": "completed",
                          "transferredSize": len(buf),
                          "finishTime": int(_time.time() * 1000)})
        return {"fileId": str(file_id), "path": out_path, "size": len(buf),
                "blocks": len(blocks), "sha1_head": hashlib.sha256(buf[:4096]).hexdigest()[:16]}

    def get_video_playinfo(self, file_id: str) -> dict:
        fid = urllib.parse.quote(str(file_id), safe="")
        return self.cli.get(f"{BASE}/full/video/{fid}/playinfo")

    def quota(self) -> dict:
        return self.cli.get(f"{BASE}/quota")

    # ---- 云服务状态（★服务端下发全部业务域名 + DC 数据中心）----
    def cloud_service_status(self) -> dict:
        """GET {INTERCONNECT}/mic/redirect/v1/user/relocation

        ★这是官方唯一的域名发现接口。响应形如：
          {note:{host}, web:{host}, find:{host,support,...},
           interconnect:{host}, gallery:{host}, key:{host},
           status:{host}, DC:"CN"}
        客户端不应硬编码域名；gY 常量只是回落默认值。
        DC 不含 "CN" → 海外数据中心 → capabilities.gallerySupported=false。
        """
        import gallery_auth as _napi
        auth = {"ssecurity": self.cli.ssec, "token": self.cli.tok,
                "cUserId": self.cli.cid}
        cli = _napi.Client(auth, host=INTERCONNECT_HOST)
        return cli.get("/mic/redirect/v1/user/relocation")

    # ---- 相册 ----
    def create_album(self, name: str) -> dict:
        data = json.dumps({"content": {"fileName": name, "type": "group"}},
                          ensure_ascii=False)
        return self.cli.post_form(f"{BASE}/full/album", {"data": data})

    # ---- 相册索引（官方形态：相册是 galleryPhotos 里 groupId="0" 的记录）----
    def search_medias(self, start_time=None, end_time=None, media_type: str = "all",
                  group_id: str = "", limit: int = 50, offset: int = 0,
                  order_by: str = "dataTaken", direction: str = "DESC",
                  max_pages: int = 30, quiet: bool = True) -> dict:
        """客户端过滤检索（对齐 PC skill `micloud_gallery_search_media`）。

        ★ 云侧无 search 端点；PC 是本地 SQLite `photoDao.searchMedias`。
        本实现翻 list_all 同步序列后按 dateTaken/groupId/type 过滤排序。
        orderBy: sortTime | dataModified | dataTaken
        direction: ASC | DESC
        时间入参支持 YYYY-MM-DD / YYYY-MM-DD HH:mm:ss / ISO8601 / epoch ms。
        """
        import datetime as _dt

        def _to_ms(v, end=False):
            if v is None or v == "":
                return None
            if isinstance(v, (int, float)):
                return int(v)
            s = str(v).strip()
            if s.isdigit():
                return int(s)
            s2 = s.replace("Z", "+00:00")
            for fmt in (None, "%Y-%m-%d", "%Y-%m-%d %H:%M:%S",
                        "%Y/%m/%d", "%Y/%m/%d %H:%M:%S"):
                try:
                    if fmt is None:
                        d = _dt.datetime.fromisoformat(s2)
                    else:
                        d = _dt.datetime.strptime(s, fmt)
                    if d.tzinfo is None:
                        d = d.replace(tzinfo=_dt.timezone.utc)
                    ms = int(d.timestamp() * 1000)
                    # 仅填日期时，上界含当天整天
                    if end and fmt in ("%Y-%m-%d", "%Y/%m/%d"):
                        ms += 24 * 3600 * 1000 - 1
                    return ms
                except Exception:
                    continue
            raise ValueError(f"invalid time: {v!r}")

        st_ms = _to_ms(start_time, end=False)
        et_ms = _to_ms(end_time, end=True)
        keymap = {"sortTime": "sortTime", "dataModified": "dataModified",
                  "dataTaken": "dateTaken", "datetaken": "dateTaken"}
        _ob = (order_by or "dataTaken")
        if _ob not in keymap:
            raise ValueError(f"invalid orderBy: {_ob}")
        sort_key = keymap[_ob]
        direction = (direction or "DESC").upper()
        if direction not in ("ASC", "DESC"):
            raise ValueError(f"invalid direction: {direction}")
        want = (media_type or "all").strip().lower() or "all"
        if want not in ("all", "image", "video"):
            raise ValueError(f"invalid media_type: {media_type}")

        rows, seen, page = [], set(), 0
        sync_tag, extra = "0", ""
        while page < max_pages:
            page += 1
            d = payload(self.list_all(sync_tag=sync_tag, limit=200,
                                      sync_extra_info=extra)) or {}
            for e in (d.get("content") or []):
                if e.get("type") == "group":
                    continue
                fid = str(e.get("id") or e.get("fileId") or "")
                if fid and fid in seen:
                    continue
                if fid:
                    seen.add(fid)
                typ = str(e.get("type") or "").lower()
                if want != "all":
                    # 云字段 type 可能是 image/video 或 mimeType 前缀
                    mt = str(e.get("mimeType") or "").lower()
                    hit = want in typ or mt.startswith(want + "/")
                    if not hit and want == "image" and ("jpg" in mt or "png" in mt or "heic" in mt or "jpeg" in mt):
                        hit = True
                    if not hit and want == "video" and ("mp4" in mt or "video" in mt):
                        hit = True
                    if not hit:
                        continue
                gid = str(e.get("groupId") or e.get("group_id") or "")
                if group_id and gid != str(group_id):
                    continue
                ts = e.get("dateTaken") or e.get("dataTaken") or e.get("sortTime") or 0
                try:
                    ts_i = int(ts or 0)
                except Exception:
                    ts_i = 0
                if st_ms is not None and ts_i and ts_i < st_ms:
                    continue
                if et_ms is not None and ts_i and ts_i > et_ms:
                    continue
                rows.append({
                    "id": fid,
                    "tag": str(e.get("tag") or ""),
                    "fileName": e.get("fileName") or e.get("title") or "",
                    "type": e.get("type") or "",
                    "mimeType": e.get("mimeType") or "",
                    "size": e.get("size") or 0,
                    "dateTaken": ts_i,
                    "sortTime": e.get("sortTime") or 0,
                    "dataModified": e.get("dataModified") or e.get("modifyTime") or 0,
                    "sha1": e.get("sha1") or "",
                    "groupId": gid,
                    "status": e.get("status") or "",
                    "_raw_keys": sorted(e.keys())[:12],
                })
            if d.get("lastPage", True):
                break
            sync_tag = str(d.get("syncTag") or sync_tag)
            extra = d.get("syncExtraInfo") or ""

        def _sk(r):
            v = r.get(sort_key)
            if sort_key == "dateTaken":
                v = r.get("dateTaken") or r.get("sortTime") or 0
            try:
                return int(v or 0)
            except Exception:
                return 0

        rows.sort(key=_sk, reverse=(direction == "DESC"))
        total = len(rows)
        offset = max(0, int(offset or 0))
        limit = max(1, min(int(limit or 50), 500))
        page_rows = rows[offset:offset + limit]
        # 去掉调试字段
        for r in page_rows:
            r.pop("_raw_keys", None)
        return {"items": page_rows, "total": total, "offset": offset,
                "limit": limit, "pages_scanned": page,
                "orderBy": order_by, "direction": direction}

    def list_albums(self, limit: int = 200, max_pages: int = 0,
                    quiet: bool = False) -> List[dict]:
        """拉全部相册。

        官方形态：相册 = listAll 里 type=group 的条目，其 id 即照片归属用的
        groupId。tag 在同一响应的 extraInfo/tag 字段。
        max_pages>0 时提前停止（相册通常在前若干页）。
        """
        out, seen = [], set()
        sync_tag, extra, page = "0", "", 0
        while True:
            page += 1
            if max_pages and page > max_pages:
                break
            d = payload(self.list_all(sync_tag=sync_tag, limit=limit,
                                      sync_extra_info=extra)) or {}
            for e in (d.get("content") or []):
                if e.get("type") != "group":
                    continue
                aid = str(e.get("id") or e.get("albumId") or "")
                if not aid or aid in seen:
                    continue
                seen.add(aid)
                out.append({
                    "id": aid,
                    "name": e.get("fileName") or e.get("title") or "",
                    "tag": str(e.get("tag") or e.get("extraInfo") or "0"),
                    "createTime": e.get("createTime") or e.get("dateTaken")
                                  or e.get("sortTime"),
                    "count": e.get("count") or e.get("photoCount"),
                    "cover": e.get("coverImageId") or e.get("cover") or "",
                    "raw": e,
                })
            if not quiet and page % 5 == 0:
                print(f"[albums] page {page} … found {len(out)}", flush=True)
            if d.get("lastPage", True):
                break
            sync_tag = str(d.get("syncTag", sync_tag))
            extra = d.get("syncExtraInfo") or ""
        return out

    def find_album(self, name: str, max_pages: int = 0,
                   quiet: bool = True) -> Optional[dict]:
        """按名字找相册（精确优先，其次包含）。"""
        albums = self.list_albums(max_pages=max_pages, quiet=quiet)
        for a in albums:
            if a["name"] == name:
                return a
        for a in albums:
            if name in a["name"]:
                return a
        return None

    def ensure_album(self, name: str, max_pages: int = 40) -> dict:
        """有则返回，无则新建。

        max_pages 限制探测范围：建相册不该先翻全库（相册记录集中在同步序列
        前段，官方 addAlbum 后本地立即 upsert 也是这个假设）。
        传 0 表示翻全量。
        """
        hit = None
        try:
            hit = self.find_album(name, max_pages=max_pages)
        except Exception as e:
            print(f"[ensure_album] 探测失败，直接新建: {e}")
        if hit:
            return hit
        r = self.create_album(name)
        c = payload(r) or {}
        if isinstance(c, dict):
            c = c.get("content") or c
        aid = str((c or {}).get("id") or "")
        return {"id": aid, "name": name,
                "tag": str((c or {}).get("tag") or "0"),
                "created": True, "raw": r}

    def delete_album(self, album_id: str, tag: str) -> dict:
        aid = urllib.parse.quote(str(album_id), safe="")
        return self.cli.post_form(f"{BASE}/full/album/{aid}/delete",
                                  {"id": str(album_id), "tag": str(tag)})

    def rename_album(self, album_id: str, tag: str, name: str) -> dict:
        # hAi.stringify with bigint-like id/tag
        content = {
            "content": {
                "fileName": name, "type": "group",
                "id": str(album_id), "tag": str(tag),
                "status": "custom",
            }
        }
        data = json.dumps(content, ensure_ascii=False)
        aid = urllib.parse.quote(str(album_id), safe="")
        return self.cli.post_form(f"{BASE}/full/album/{aid}/rename",
                                  {"albumId": str(album_id), "data": data})

    def list_in_album(self, album_id: str, limit: int = 200,
                      all_pages: bool = True, max_pages: int = 0,
                      want_total: int = 0, quiet: bool = False) -> List[dict]:
        """列出某个相册里的照片。

        归属判定：照片的 groupId == 相册的 fileId。
        官方 UI 切相册就是切这个 groupId 过滤条件。

        ★服务端无 groupId 过滤接口，只能全量翻页后本地筛。
        max_pages/want_total 用于限流（相册内照片通常集中在同步序列靠后段，
        想拿全就必须翻完；只取样时用 max_pages）。
        """
        want = str(album_id)
        out, sync_tag, extra, page = [], "0", "", 0
        while True:
            page += 1
            if max_pages and page > max_pages:
                break
            d = payload(self.list_all(sync_tag=sync_tag, limit=limit,
                                      sync_extra_info=extra)) or {}
            for e in (d.get("content") or []):
                if e.get("type") == "group":
                    continue
                gid = str(e.get("groupId") or e.get("group_id") or "")
                if gid == want:
                    out.append(e)
            if not quiet and page % 10 == 0:
                print(f"[album {want}] page {page} … {len(out)} hits",
                      flush=True)
            if not all_pages or d.get("lastPage", True):
                break
            if want_total and len(out) >= want_total:
                break
            sync_tag = str(d.get("syncTag", sync_tag))
            extra = d.get("syncExtraInfo") or ""
        return out

    def upload_to_album(self, file_path: str, album_name_or_id: str,
                        auto_create: bool = True) -> dict:
        """上传文件到指定相册（按名字或 id）。

        album_name_or_id 是纯数字 → 当作相册 id；否则当名字（可自动新建）。
        底层 groupId 即相册 id。
        """
        key = str(album_name_or_id)
        if key.isdigit():
            album_id = key
        else:
            alb = (self.ensure_album(key) if auto_create
                   else self.find_album(key))
            if not alb or not alb.get("id"):
                raise RuntimeError(f"album not found: {key}")
            album_id = alb["id"]
        r = self.upload_image(file_path, group_id=album_id)
        if isinstance(r, dict):
            r["albumId"] = album_id
            r["album"] = key
        return r

    def upload_dir(self, dir_path: str, album_name_or_id: str = "",
                   recursive: bool = True, skip_uploaded: bool = True,
                   pattern: str = "") -> dict:
        """批量上传目录（同步照片的主入口）。

        skip_uploaded: 先拉云端 sha1 集合，命中则跳过（真去重，不依赖秒传）。
        pattern: 可选 glob 过滤，如 "*IMG_*"。
        """
        import hashlib as _hl
        import glob as _glob

        exts = {".jpg", ".jpeg", ".jpe", ".png", ".gif", ".bmp", ".heic",
                ".heif", ".avci", ".raw", ".mp4"}
        files: List[str] = []
        if pattern:
            files = [p for p in _glob.glob(
                os.path.join(dir_path, "**" if recursive else "", pattern),
                recursive=recursive) if os.path.isfile(p)]
        else:
            if recursive:
                for root, _, names in os.walk(dir_path):
                    for n in names:
                        if os.path.splitext(n)[1].lower() in exts:
                            files.append(os.path.join(root, n))
            else:
                for n in os.listdir(dir_path):
                    p = os.path.join(dir_path, n)
                    if os.path.isfile(p) and os.path.splitext(n)[1].lower() in exts:
                        files.append(p)
        files.sort()

        cloud_sha1 = set()
        if skip_uploaded:
            print("[dir] 拉取云端 sha1 索引…")
            cloud_sha1 = self.cloud_sha1_set()
            print(f"[dir] 云端已知 {len(cloud_sha1)} 个 sha1")

        ok, skipped, failed = [], [], []
        for i, p in enumerate(files, 1):
            name = os.path.basename(p)
            try:
                if skip_uploaded:
                    with open(p, "rb") as f:
                        h = _hl.sha1()
                        for chunk in iter(lambda: f.read(1 << 20), b""):
                            h.update(chunk)
                    if h.hexdigest() in cloud_sha1:
                        print(f"[{i}/{len(files)}] SKIP {name} (already in cloud)")
                        skipped.append(p)
                        continue
                print(f"[{i}/{len(files)}] UP   {name} "
                      f"({os.path.getsize(p)/1048576:.1f} MiB)")
                r = (self.upload_to_album(p, album_name_or_id)
                     if album_name_or_id else self.upload_image(p))
                fid = (r or {}).get("fileId") if isinstance(r, dict) else None
                if fid:
                    ok.append({"path": p, "fileId": fid})
                else:
                    failed.append({"path": p, "error": (r or {}).get("_error")
                                   if isinstance(r, dict) else "no fileId"})
            except Exception as e:
                print(f"[{i}/{len(files)}] FAIL {name}: {e}")
                failed.append({"path": p, "error": str(e)})
        return {"total": len(files), "uploaded": ok,
                "skipped": skipped, "failed": failed}

    def cloud_sha1_set(self, limit: int = 200) -> set:
        """翻全量列表收集云端已有 sha1（用于增量上传去重）。"""
        out, sync_tag, extra = set(), "0", ""
        while True:
            d = payload(self.list_all(sync_tag=sync_tag, limit=limit,
                                      sync_extra_info=extra)) or {}
            for e in (d.get("content") or []):
                if e.get("type") == "group":
                    continue
                s = e.get("sha1")
                if isinstance(s, str) and s:
                    out.add(s.lower())
            if d.get("lastPage", True):
                break
            sync_tag = str(d.get("syncTag", sync_tag))
            extra = d.get("syncExtraInfo") or ""
        return out

    # ---- 回收站（最近删除）----
    def list_recycle(self, limit: int = 200, max_pages: int = 0,
                     quiet: bool = False) -> List[dict]:
        """翻 deleted/list 拿全部回收站条目。

        ★与 list_all 是两条独立同步流（独立 syncTag / syncExtraInfo），
        官方 SyncEngine.syncRecycle 单独维护 watermark["recycleSyncTag"]。
        官方过滤: fileId != "" && groupId != "1000"（"1000" = 本地占位/系统）。
        响应 content 里 deleteTime==0 的条目官方会用 sortTime||now 补齐。
        """
        out, sync_tag, page = [], "0", 0
        while True:
            page += 1
            if max_pages and page > max_pages:
                break
            d = payload(self.list_deleted(sync_tag=sync_tag, limit=limit)) or {}
            for e in (d.get("content") or []):
                fid = str(e.get("id") or e.get("fileId") or "")
                gid = str(e.get("groupId") or "")
                if not fid or gid == "1000":
                    continue
                if not e.get("deleteTime"):
                    e["deleteTime"] = e.get("sortTime") or e.get("dateTaken") or 0
                out.append(e)
            if not quiet and page % 5 == 0:
                print(f"[recycle] page {page} … {len(out)}", flush=True)
            if d.get("lastPage", True):
                break
            sync_tag = str(d.get("syncTag", sync_tag))
        return out

    def purge_photos(self, items: List[Dict[str, str]]) -> dict:
        """彻底删除（回收站 → 永久）。items = [{id, tag}]，官方上限 30/批。"""
        return self.batch_purge(items)

    def recover_photos(self, items: List[Dict[str, str]]) -> dict:
        """从回收站恢复。items = [{id, tag}]。"""
        return self.batch_recovery(items)

    # ---- 传输列表（官方是纯本地 SQLite 状态，无服务端查询接口）----
    #
    # ★官方 UI「传输列表」= galleryUploadTasks + galleryDownloadTasks 两张本地表。
    #   服务端不提供传输任务查询，进度靠客户端本地落库 + IPC 事件推送。
    #   Python 端没有常驻进程，所以这里实现一个最小本地任务库（JSON 落盘），
    #   让 --transfer-list 有真实数据可看，也让 upload/download 可续传。

    def _tasks_path(self) -> str:
        return os.path.join(RUNTIME, "gallery_transfer_tasks.json")

    def load_tasks(self) -> List[dict]:
        p = self._tasks_path()
        if not os.path.exists(p):
            return []
        try:
            with open(p, encoding="utf-8") as f:
                return json.load(f) or []
        except Exception:
            return []

    def save_tasks(self, tasks: List[dict]) -> None:
        os.makedirs(RUNTIME, exist_ok=True)
        with open(self._tasks_path(), "w", encoding="utf-8") as f:
            json.dump(tasks, f, ensure_ascii=False, indent=2, default=str)

    def upsert_task(self, task: dict) -> dict:
        """按 transferId(=taskId) UPSERT，复刻官方 task_id 主键语义。"""
        tasks = self.load_tasks()
        for i, t in enumerate(tasks):
            if t.get("transferId") == task.get("transferId"):
                tasks[i] = {**t, **task}
                self.save_tasks(tasks)
                return tasks[i]
        tasks.append(task)
        self.save_tasks(tasks)
        return task

    def list_transfers(self, flt: str = "all") -> List[dict]:
        """flt: all | uploading | downloading"""
        tasks = self.load_tasks()
        if flt in ("uploading", "downloading"):
            tasks = [t for t in tasks if t.get("transferType") == flt]
        return tasks

    def delete_transfer_tasks(self, ids: List[str]) -> int:
        keep = [t for t in self.load_tasks()
                if t.get("transferId") not in set(ids)]
        n = len(self.load_tasks()) - len(keep)
        self.save_tasks(keep)
        return n

    def clear_transfer_tasks(self, flt: str = "all") -> int:
        """复刻官方 clearTransferTasks:
        - uploading   → 清全部上传任务（含未完成）
        - downloading → 清全部下载任务（含未完成）
        - 其它/all    → 只清【已完成】任务
        """
        tasks = self.load_tasks()
        if flt == "uploading":
            keep = [t for t in tasks if t.get("transferType") != "uploading"]
        elif flt == "downloading":
            keep = [t for t in tasks if t.get("transferType") != "downloading"]
        else:
            keep = [t for t in tasks if t.get("transferStatus") != "completed"]
        n = len(tasks) - len(keep)
        self.save_tasks(keep)
        return n

    # ---- 缩略图（官方 E2EE 链，非 E2EE 账号也可显式调用）----
    def create_thumbnail_upload(self, file_id: str, creator_id: str,
                                small: dict, large: dict) -> dict:
        """small/large = {sha1, md5, size, encryptInfo?}"""
        arr = []
        for meta, res in ((small, 270), (large, 1080)):
            item = {"requestThumbMeta": {"resolution": res,
                                         "sha1": meta["sha1"],
                                         "md5": meta["md5"],
                                         "size": meta["size"]}}
            if meta.get("encryptInfo"):
                item["encryptInfo"] = meta["encryptInfo"]
            arr.append(item)
        fid = urllib.parse.quote(str(file_id), safe="")
        return self.cli.post_form(
            f"{BASE}/full/{fid}/create/thumbnail",
            {"creatorId": str(creator_id),
             "thumbnailInfos": json.dumps(arr, ensure_ascii=False)})

    def commit_thumbnail_upload(self, file_id: str, creator_id: str,
                                metas: List[dict]) -> dict:
        """metas = [{meta, sha1, size, resolution, commitMeta, clusterId, encryptInfo?}]"""
        arr = []
        for m in metas:
            item = {"kssCommit": {
                "meta": m["meta"], "sha1": m["sha1"], "size": m["size"],
                "resolution": m["resolution"],
                "commit_meta": m["commitMeta"],
                "clusterId": m.get("clusterId", 0),
                "kss_state": "OK"}}
            if m.get("encryptInfo"):
                item["encryptInfo"] = m["encryptInfo"]
            arr.append(item)
        fid = urllib.parse.quote(str(file_id), safe="")
        return self.cli.post_form(
            f"{BASE}/full/{fid}/commit/thumbnail",
            {"creatorId": str(creator_id),
             "commitMetas": json.dumps(arr, ensure_ascii=False)})

    # ---- 照片 ----
    def move_photo(self, file_id: str, to_album_id: str,
                   record_key: str = "") -> dict:
        fid = urllib.parse.quote(str(file_id), safe="")
        p: Dict[str, Any] = {"id": str(file_id), "toAlbumId": str(to_album_id)}
        if record_key:
            p["recordKey"] = record_key
        return self.cli.post_form(f"{BASE}/full/image/{fid}/move", p)

    def copy_photo(self, file_id: str, to_album_id: str, tag: str,
                   record_key: str = "") -> dict:
        fid = urllib.parse.quote(str(file_id), safe="")
        p: Dict[str, Any] = {"id": str(file_id), "toAlbumId": str(to_album_id),
                             "tag": str(tag)}
        if record_key:
            p["recordKey"] = record_key
        return self.cli.post_form(f"{BASE}/full/image/{fid}/copy", p)

    def batch_delete(self, items: List[Dict[str, str]]) -> dict:
        content = json.dumps(
            [{"id": str(i["id"]), "tag": str(i["tag"])} for i in items])
        return self.cli.post_form(f"{BASE}/full/image/batchdelete",
                                  {"content": content})

    def batch_purge(self, items: List[Dict[str, str]]) -> dict:
        content = json.dumps(
            [{"id": str(i["id"]), "tag": str(i["tag"])} for i in items])
        return self.cli.post_form(f"{BASE}/full/image/batchpurge",
                                  {"content": content})

    def batch_recovery(self, items: List[Dict[str, str]]) -> dict:
        content = json.dumps(
            [{"id": str(i["id"]), "tag": str(i["tag"])} for i in items])
        return self.cli.post_form(f"{BASE}/full/image/batchrecovery",
                                  {"content": content})

    # ---- 上传（复刻 FAi + UploadService.doUpload）----
    def create_upload_task(self, params: dict, video: bool = False) -> dict:
        path = f"{BASE}/full/video" if video else f"{BASE}/full"
        return self.cli.post_form(path, params)

    def confirm_upload(self, file_id: str, params: dict,
                       video: bool = False) -> dict:
        fid = urllib.parse.quote(str(file_id), safe="")
        path = (f"{BASE}/full/video/{fid}/storage" if video
                else f"{BASE}/full/{fid}/storage")
        return self.cli.post_form(path, params)

    def upload_image(self, file_path: str, group_id: str = "1",
                     title: str = "") -> dict:
        """完整上传链：分析分块 → createUploadTask → KSS 传块 → confirm

        复刻 hNt / _buildUploadParams / d6i / cNt / _buildConfirmParams
        块大小 Ou = 4MB；E2EE 本账号未开，走 dataProtected=false 分支。
        ★ groupId 必填，缺省会 10008；系统相册 1=相机 2=截屏。
        """
        import hashlib
        import mimetypes
        import os as _os
        import time as _time

        BLOCK = 4 * 1024 * 1024
        size = _os.path.getsize(file_path)
        name = _os.path.basename(file_path)
        ext = _os.path.splitext(name)[1].lower().lstrip(".")
        mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
        st = _os.stat(file_path)
        date_modified = int(st.st_mtime * 1000)
        date_taken = int((st.st_birthtime if st.st_birthtime > 0
                          else st.st_mtime) * 1000)
        # 文件名里的时间戳优先（xNt）
        import re as _re
        m = _re.match(r"^(?:IMG|VID)_(\d{4})(\d{2})(\d{2})_(\d{2})(\d{2})(\d{2})",
                      name)
        if m:
            date_taken = int(_time.mktime(
                tuple(int(x) for x in m.groups()) + (0, 0, -1)) * 1000)

        # 分块 + 全文件 sha1
        block_infos = []
        full_sha1 = hashlib.sha1()
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(BLOCK)
                if not chunk:
                    break
                full_sha1.update(chunk)
                block_infos.append({
                    "sha1": hashlib.sha1(chunk).hexdigest(),
                    "md5": hashlib.md5(chunk).hexdigest(),
                    "size": len(chunk),
                })
        file_sha1 = full_sha1.hexdigest()

        content = {
            "dateModified": date_modified,
            "dateTaken": date_taken,
            "description": "",
            "fileName": name,
            "groupId": str(group_id),
            "mimeType": mime,
            "sha1": file_sha1,
            "size": size,
            "type": "image",
        }
        if title:
            content["title"] = title
        data_str = json.dumps({"content": content, "block_infos": block_infos},
                              ensure_ascii=False)
        params = {
            "data": data_str,
            "isClientUploadThumbnail": "false",
            "withThumbnail": "true",
        }
        print(f"[upload] {name} size={size} blocks={len(block_infos)} "
              f"sha1={file_sha1[:12]}… group={group_id}")

        # 传输列表：登记任务（复刻官方 UploadService.addTasks）
        import uuid as _uuid
        task_id = _uuid.uuid4().hex
        self.upsert_task({
            "transferId": task_id,
            "transferType": "uploading",
            "transferStatus": "transferring",
            "filePath": file_path,
            "fileName": name,
            "fileSize": size,
            "transferredSize": 0,
            "groupId": str(group_id),
            "serverErrorCode": 0,
            "operationTime": int(_time.time() * 1000),
        })

        r = self.create_upload_task(params, video=False)
        body = payload(r) or {}
        if not isinstance(body, dict):
            print("[upload] bad response:", json.dumps(r, ensure_ascii=False)[:800])
            self.upsert_task({"transferId": task_id, "transferStatus": "failed",
                              "serverErrorCode": 4100})
            return {"_error": "bad response", "raw": r}
        # 形状: data.data = {content:{id,fileExists}, kss:{file_meta,node_urls,block_metas}}
        c = body.get("content") or body
        file_id = str(c.get("id") or "")
        exists = bool(c.get("fileExists") or c.get("isDuplicated")
                      or body.get("fileExists") or body.get("isDuplicated"))
        kss = body.get("kss") or {}
        file_meta = kss.get("file_meta") or ""
        print(f"[upload] fileId={file_id} exists={exists} "
              f"has_kss={bool(kss)} keys={list(body.keys())[:8]}")
        if not file_id:
            return {"_error": "no content.id", "raw": r}

        commit_metas = []
        if exists:
            print("[upload] 秒传命中，跳过块上传")
        else:
            node_urls = kss.get("node_urls") or []
            block_metas = kss.get("block_metas") or []
            if not node_urls or not block_metas:
                return {"_error": "missing kss.node_urls/block_metas",
                        "raw": body}
            kss_url = node_urls[0]
            print(f"[upload] kss={kss_url[:60]}… blocks={len(block_metas)}")
            with open(file_path, "rb") as f:
                for i, bm in enumerate(block_metas):
                    if bm.get("is_existed"):
                        commit_metas.append(bm.get("block_meta"))
                        continue
                    chunk = f.read(BLOCK)
                    meta = bm.get("block_meta") or ""
                    commit = self._kss_upload_block(
                        kss_url, file_meta, meta, chunk)
                    commit_metas.append(commit)
                    print(f"[upload]   block {i+1}/{len(block_metas)} ok")

        # confirm
        confirm_obj = {
            "content": content,
            "block_infos": block_infos,
            "kss": {
                "file_meta": file_meta,
                "commit_metas": [{"commit_meta": cm} for cm in commit_metas],
            },
        }
        confirm = {
            "data": json.dumps(confirm_obj, ensure_ascii=False),
            "withThumbnail": "true",
            "exifProcess": "true",
        }
        r2 = self.confirm_upload(file_id, confirm, video=False)
        print("[upload] confirm:", json.dumps(payload(r2) or r2,
                                              ensure_ascii=False)[:500])
        self.upsert_task({"transferId": task_id, "transferStatus": "completed",
                          "transferredSize": size, "fileId": file_id,
                          "finishTime": int(_time.time() * 1000)})
        return {"fileId": file_id, "sha1": file_sha1, "confirm": r2}

    def upload_video(self, file_path: str, group_id: str,
                     title: str = "") -> dict:
        """完整上传链（视频）：分析分块 → createUploadTask(/full/video) →
        KSS 传块 → confirm(/full/video/{id}/storage)

        与 upload_image 的唯一差异（已由 ESP32 设备侧实机验证）：
          1. createUploadTask 路径 /full/video（图片为 /full）
          2. confirm 路径 /full/video/{id}/storage（图片为 /full/{id}/storage）
          3. content.type="video"、mimeType="video/mp4"
        KSS 传块链路两者完全相同。
        """
        import hashlib
        import os as _os
        import time as _time

        BLOCK = 4 * 1024 * 1024
        size = _os.path.getsize(file_path)
        name = _os.path.basename(file_path)
        mime = "video/mp4"
        st = _os.stat(file_path)
        date_modified = int(st.st_mtime * 1000)
        date_taken = int((st.st_birthtime if st.st_birthtime > 0
                          else st.st_mtime) * 1000)

        # 分块 + 全文件 sha1（与图片同构）
        block_infos = []
        full_sha1 = hashlib.sha1()
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(BLOCK)
                if not chunk:
                    break
                full_sha1.update(chunk)
                block_infos.append({
                    "sha1": hashlib.sha1(chunk).hexdigest(),
                    "md5": hashlib.md5(chunk).hexdigest(),
                    "size": len(chunk),
                })
        file_sha1 = full_sha1.hexdigest()

        content = {
            "dateModified": date_modified,
            "dateTaken": date_taken,
            "description": "",
            "fileName": name,
            "groupId": str(group_id),
            "mimeType": mime,
            "sha1": file_sha1,
            "size": size,
            "type": "video",
        }
        if title:
            content["title"] = title
        data_str = json.dumps({"content": content, "block_infos": block_infos},
                              ensure_ascii=False)
        params = {
            "data": data_str,
            "isClientUploadThumbnail": "false",
            "withThumbnail": "true",
        }
        print(f"[upload-video] {name} size={size} blocks={len(block_infos)} "
              f"sha1={file_sha1[:12]}… group={group_id}")

        r = self.create_upload_task(params, video=True)
        body = payload(r) or {}
        if not isinstance(body, dict):
            print("[upload-video] bad response:",
                  json.dumps(r, ensure_ascii=False)[:800])
            return {"_error": "bad response", "raw": r}
        c = body.get("content") or body
        file_id = str(c.get("id") or "")
        exists = bool(c.get("fileExists") or c.get("isDuplicated")
                      or body.get("fileExists") or body.get("isDuplicated"))
        kss = body.get("kss") or {}
        file_meta = kss.get("file_meta") or ""
        print(f"[upload-video] fileId={file_id} exists={exists} "
              f"has_kss={bool(kss)} keys={list(body.keys())[:8]}")
        if not file_id:
            return {"_error": "no content.id", "raw": r}

        commit_metas = []
        if exists:
            # ★ 秒传：服务端不回 kss，confirm 必 10008 → 改走 move 入相册
            print("[upload-video] 秒传命中 → move 入相册")
            r3 = self.move_photo(file_id, str(group_id))
            print("[upload-video] move:", json.dumps(payload(r3) or r3,
                                                     ensure_ascii=False)[:300])
            return {"fileId": file_id, "sha1": file_sha1, "moved": True,
                    "move": r3}

        node_urls = kss.get("node_urls") or []
        block_metas = kss.get("block_metas") or []
        if not node_urls or not block_metas:
            return {"_error": "missing kss.node_urls/block_metas", "raw": body}
        kss_url = node_urls[0]
        print(f"[upload-video] kss={kss_url[:60]}… blocks={len(block_metas)}")
        with open(file_path, "rb") as f:
            for i, bm in enumerate(block_metas):
                if bm.get("is_existed"):
                    commit_metas.append(bm.get("block_meta"))
                    continue
                chunk = f.read(BLOCK)
                meta = bm.get("block_meta") or ""
                commit = self._kss_upload_block(kss_url, file_meta, meta, chunk)
                commit_metas.append(commit)
                print(f"[upload-video]   block {i+1}/{len(block_metas)} ok")

        confirm_obj = {
            "content": content,
            "block_infos": block_infos,
            "kss": {
                "file_meta": file_meta,
                "commit_metas": [{"commit_meta": cm} for cm in commit_metas],
            },
        }
        confirm = {
            "data": json.dumps(confirm_obj, ensure_ascii=False),
            "withThumbnail": "true",
            "exifProcess": "true",
        }
        r2 = self.confirm_upload(file_id, confirm, video=True)
        print("[upload-video] confirm:", json.dumps(payload(r2) or r2,
                                                    ensure_ascii=False)[:500])
        return {"fileId": file_id, "sha1": file_sha1, "confirm": r2}

    def _kss_upload_block(self, kss_url: str, file_meta: str,
                          block_meta: str, data: bytes) -> str:
        """复刻 cNt — POST {kss}/upload_block_chunk?chunk_pos=0&file_meta=&block_meta=
        body = 原始块字节，Content-Type 标成 form-urlencoded（源码如此）
        """
        import urllib.request
        url = (f"{kss_url.rstrip('/')}/upload_block_chunk"
               f"?chunk_pos=0&file_meta={urllib.parse.quote(file_meta, safe='')}"
               f"&block_meta={urllib.parse.quote(block_meta, safe='')}")
        req = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        for attempt in range(3):
            try:
                resp = urllib.request.urlopen(req, timeout=60)
                j = json.loads(resp.read().decode("utf-8", "replace"))
                cm = j.get("commit_meta")
                if cm is None:
                    raise ValueError(f"missing commit_meta: {j}")
                return cm
            except Exception as e:
                if attempt == 2:
                    raise
                print(f"[upload]   retry block: {e}")
                import time
                time.sleep(attempt + 1)
        return ""

