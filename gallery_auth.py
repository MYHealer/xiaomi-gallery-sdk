"""
gallery_auth.py — Xiaomi micloud signing / transport layer (PC noteapi-compatible).

Extracted from the reverse-engineered HyperConnect PC client (v2.0.2.524).
All parameters except those starting with "_" are AES-CBC encrypted; a SHA1
signature over [METHOD, path, sorted k=v, ssecurity] is sent in the clear.
Responses use Xiaomi's custom hex-length framing, base64 and AES-CBC.

Personal study / research only. See LICENSE.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import ssl
import sys
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

HOST = "galleryapi.micloud.xiaomi.net"
INTERCONNECT_HOST = "g.interconnectapi.micloud.xiaomi.net"
RUNTIME = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".runtime")
IV = b"0102030405060708"


def load_auth() -> Dict[str, Any]:
    """Read gallery credentials, merging noteapi_auth.json with mi_auth.json.

    noteapi_auth.json holds {token, ssecurity, cUserId, userId} but no passToken;
    mi_auth.refresh_token() needs passToken to renew serviceToken, so merge from
    mi_auth.json after verifying both files belong to the same account (userId).
    A newer micloud serviceToken from mi_auth.json always wins over the legacy
    ``token`` field, which may be a stale mijia token.
    """
    note_path = os.path.join(RUNTIME, "noteapi_auth.json")
    mi_path = os.path.join(RUNTIME, "mi_auth.json")

    def _read(path: str) -> Dict[str, Any]:
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    auth = _read(note_path) if os.path.exists(note_path) else {}
    mi = _read(mi_path) if os.path.exists(mi_path) else {}

    if not auth and mi:
        auth = {
            "token": mi.get("serviceToken", ""),
            "ssecurity": mi.get("ssecurity", ""),
            "cUserId": mi.get("cUserId", ""),
            "userId": mi.get("userId", ""),
        }

    if mi and str(mi.get("userId", "")) == str(auth.get("userId", "")):
        for k in ("passToken", "deviceId", "serviceToken", "cUserId"):
            if not auth.get(k) and mi.get(k):
                auth[k] = mi[k]
        if mi.get("serviceToken"):
            auth["token"] = mi["serviceToken"]
            if mi.get("ssecurity"):
                auth["ssecurity"] = mi["ssecurity"]

    if not auth.get("passToken"):
        print("[auth] WARN: no passToken (mi_auth.json missing or userId "
              "mismatch); 401 auto-refresh unavailable, re-scan QR to re-login")
    return auth


def _aes(ssec: str, mode: int):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key = base64.b64decode(ssec)
    assert len(key) == 16, f"aesKey len={len(key)} != 16"
    c = Cipher(algorithms.AES(key), modes.CBC(IV))
    return c.encryptor() if mode == 1 else c.decryptor()


def _pad(b: bytes) -> bytes:
    n = 16 - (len(b) % 16)
    return b + bytes([n]) * n


def _unpad(b: bytes) -> bytes:
    if not b:
        return b
    n = b[-1]
    return b[:-n] if 1 <= n <= 16 and b[-n:] == bytes([n]) * n else b


def enc(v: Any, ssec: str) -> str:
    e = _aes(ssec, 1)
    return base64.b64encode(
        e.update(_pad(str(v).encode("utf-8"))) + e.finalize()).decode()


def dec(b64: str, ssec: str) -> str:
    d = _aes(ssec, 2)
    return _unpad(d.update(base64.b64decode(b64)) + d.finalize()).decode(
        "utf-8", "replace")


def sign(method: str, path: str, params: Dict[str, Any], ssec: str) -> str:
    """pn.b.n —— [METHOD, encodedPath, "k=v" 字典序, ssecurity] join '&' → b64(SHA1)"""
    parts = [method.upper(), urllib.parse.urlparse(path).path]
    for k in sorted(params.keys()):
        parts.append(f"{k}={params[k]}")
    parts.append(ssec)
    return base64.b64encode(
        hashlib.sha1("&".join(parts).encode("utf-8")).digest()).decode()


def _send_raw(req: bytes, ip: str, host: str) -> Tuple[str, str]:
    import socket
    import ssl
    ctx = ssl.create_default_context()
    s = socket.create_connection((ip, 443), timeout=25)
    ss = ctx.wrap_socket(s, server_hostname=host)
    ss.sendall(req)
    buf = b""
    while True:
        d = ss.recv(65536)
        if not d:
            break
        buf += d
    ss.close()
    txt = buf.decode("utf-8", "replace")
    head, _, payload = txt.partition("\r\n\r\n")
    return head.split("\r\n")[0], payload


def _deframe(body: str) -> str:
    """小米自定义分帧解码 —— 返回拼接后的完整 base64 串

    ★ 真实格式 (实测 363KB 响应):
        <hexlen>\\r\\n<data of exactly that many bytes>\\r\\n
        <hexlen>\\r\\n<data>\\r\\n
        ...
        <hexlen>\\r\\n<data>\\r\\n
      长度是【十六进制 ASCII】, 且精确等于其后 data 段的字节数。
      小响应只有一帧 (如 guide/status 的 "98" = 0x98 = 152B);
      大响应多帧 (如 full: 3f37→10000→4000→…)。
      ★ "98"/"80"/"ac" 不是模式标识, 就是十六进制长度 —— 曾被误读为 E2EE 前缀。

    实现: 逐行扫描, 若某行是纯十六进制且下一行长度吻合, 则消费两行。
    """
    out: List[str] = []
    lines = body.splitlines()
    i = 0
    while i < len(lines):
        ln = lines[i].strip()
        if not ln:
            i += 1
            continue
        # 末尾 chunked 终止符 "0"
        if ln == "0":
            i += 1
            continue
        # 尝试当作 hex 长度
        try:
            n = int(ln, 16)
        except ValueError:
            out.append(ln)
            i += 1
            continue
        # 下一行是否正好 n 字节
        if i + 1 < len(lines) and len(lines[i + 1]) == n:
            out.append(lines[i + 1].strip())
            i += 2
            continue
        # 长度不吻合: 该行就是数据(或最后一个残余)
        out.append(ln)
        i += 1
    return "".join(out)


def _parse_e2ee(body: str, ssec: str) -> dict:
    """分帧 → base64 → AES 解密 → JSON

    响应类型:
      "@json:" 开头  → 明文 JSON
      其余           → 自定义分帧的 base64 密文
    """
    b = body.lstrip()
    if b.startswith("@json:"):
        return _json_or_raw(b[6:])
    b64 = _deframe(b)
    if b64.startswith("{") or b64.startswith("["):
        return _json_or_raw(b64)
    if not b64:
        return {"_raw": ""}
    try:
        return _json_or_raw(dec(b64, ssec))
    except Exception as e:
        return {"_raw": f"<decrypt failed {type(e).__name__}: {e}> {b64[:200]}"}


def _json_or_raw(s: str) -> dict:
    try:
        return json.loads(s)
    except Exception:
        return {"_raw": s[:800]}


class Client:
    """复刻 electron ServicesClient 的 get / postForm"""

    def __init__(self, auth: dict, ip: str = "", host: str = HOST,
                 auth_file: str = ""):
        self.ssec = auth["ssecurity"]
        self.tok = auth["token"]
        self.cid = auth.get("cUserId", "")
        self.host = host
        self.ip = ip or _resolve(host)
        self._count = 0
        # ★ 凭据来源文件：401 续约成功后回写这里，让下次启动直接用新 token。
        #   空串 = 不回写（如临时构造的 client）。
        self.auth_file = auth_file
        # ★ 额外自定义请求头 (CloudKit 的 appId 走 header, 见 25 号规格 §2.1)
        self.extra_headers: Dict[str, str] = {}

    def _common(self) -> Dict[str, Any]:
        self._count += 1
        return {
            "_apkversion": "4.3.5",
            "_apkversioncode": "43005",
            "_backend": "false",
            "_delta": "0",
            "_count": str(self._count),
        }

    def _cookies(self) -> str:
        return "; ".join(x for x in [
            f"serviceToken={self.tok}" if self.tok else "",
            f"cUserId={self.cid}" if self.cid else "",
        ] if x)

    def _try_refresh(self) -> bool:
        """Try to refresh credentials via mi_auth. Returns True if refreshed.

        ★ refresh_token() 内部读 .runtime/mi_auth.json（那里有 passToken，
          是续约的燃料），成功后 save_auth() 回写同一文件。
          本 Client 的 auth 来源可能不同（如 galleryapi_pc.load_auth() 读的是
          noteapi_auth.json），故刷新后必须把新凭据同步回「我们的」来源文件，
          否则下次进程启动又拿旧 token。
        """
        try:
            import mi_auth as _mi_auth
        except ImportError:
            return False
        print("  [401] attempting token refresh...")
        auth = _mi_auth.refresh_token()
        if not auth:
            print("  [401] refresh failed")
            return False
        self.tok = auth["serviceToken"]
        self.ssec = auth["ssecurity"]
        self.cid = auth.get("cUserId", self.cid)
        print(f"  [401] refreshed, new token len={len(self.tok)}")
        self._persist_auth()
        return True

    def _persist_auth(self) -> None:
        """把当前凭据写回 self.auth_file（若有）。失败只告警，不影响请求。"""
        if not self.auth_file:
            return
        try:
            cur: Dict[str, Any] = {}
            if os.path.exists(self.auth_file):
                with open(self.auth_file, encoding="utf-8") as f:
                    cur = json.load(f)
            cur["token"] = self.tok
            cur["serviceToken"] = self.tok
            cur["ssecurity"] = self.ssec
            cur["cUserId"] = self.cid
            with open(self.auth_file, "w", encoding="utf-8") as f:
                json.dump(cur, f, ensure_ascii=False, indent=2)
            print(f"  [401] credentials persisted -> {self.auth_file}")
        except Exception as e:
            print(f"  [401] persist failed: {e}")

    def get(self, path: str, params: Optional[Dict[str, Any]] = None) -> dict:
        r = self._get_once(path, params)
        if self._is_401(r) and self._try_refresh():
            r = self._get_once(path, params)      # 用新 token 重签重发
        return r

    def _get_once(self, path: str, params: Optional[Dict[str, Any]]) -> dict:
        p = self._common()
        for k, v in (params or {}).items():
            if v is None or v == "":
                continue
            p[k] = v if k.startswith("_") else enc(v, self.ssec)
        p["signature"] = sign("GET", path, p, self.ssec)
        qs = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}"
                      for k, v in p.items())
        lines = [f"GET {path}?{qs} HTTP/1.1"] + _hdr_base(self, path)
        st, body = _send_raw(("\r\n".join(lines) + "\r\n\r\n").encode(),
                             self.ip, self.host)
        return {"status": st, "data": _parse_e2ee(body, self.ssec)}

    def post_form(self, path: str, params: Dict[str, Any]) -> dict:
        r = self._post_once(path, params)
        if self._is_401(r) and self._try_refresh():
            r = self._post_once(path, params)
        return r

    def _post_once(self, path: str, params: Dict[str, Any]) -> dict:
        p = self._common()
        for k, v in params.items():
            if v is None:
                continue
            p[k] = v if k.startswith("_") else enc(v, self.ssec)
        p["signature"] = sign("POST", path, p, self.ssec)
        body = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}"
                        for k, v in p.items())
        lines = ["POST " + path + " HTTP/1.1"] + _hdr_base(self, path) + [
            "Content-Type: application/x-www-form-urlencoded",
            f"Content-Length: {len(body.encode())}",
        ]
        st, rb = _send_raw(
            ("\r\n".join(lines) + "\r\n\r\n" + body).encode(),
            self.ip, self.host)
        return {"status": st, "data": _parse_e2ee(rb, self.ssec)}

    @staticmethod
    def _is_401(r: dict) -> bool:
        """响应是否鉴权失败。log_in_album 等接口会把 401 放在 status 字符串里。"""
        st = str(r.get("status", ""))
        return "401" in st or "Unauthorized" in st


def _resolve(host: str) -> str:
    import socket
    try:
        return socket.gethostbyname(host)
    except Exception:
        return "161.117.96.24"


def _hdr_base(client: "Client", path: str) -> List[str]:
    """★ PC 端真实请求头集合 —— 复刻 bwi.buildHeaders()

    官方 bwi.buildHeaders() 只返回:
        { ...this.getHeaders(), "X-XIAOMI-SUPPORT-REDIRECT": "true" }
    而 noteapi 用的 client (createClient(defaultHost=NOTE)) 的 getHeaders() 回调
    只注入 E2EE (且默认 isEnabled=false → X-E2EE-STATUS:"false")。

    ★★ 实测决定: 绝不能发 X-E2EE: 1.0.0 + X-E2EE-STATUS: 0 (Android 那套)。
       一旦带 X-E2EE, 服务端切到 E2EE 封装分支 (响应前缀 "ac"),
       而对本账号该分支未开通 → 一律回 {"code":-1,"reason":"服务维护中,请等待"}。
       去掉后响应前缀为 "98", code=0 正常返回。

    ★ extra_headers: 额外自定义请求头 (CloudKit 的 appId 就走header,
       见 25 号规格 §2.1)。None 时行为与原来完全一致。
    """
    return [
        f"Host: {client.host}",
        f"Cookie: {client._cookies()}",
        "User-Agent: APP/Xiaomi miclaw APPV/0.0.1-beta.114+a3e3203f "
        "Chrome/144.0.7559.111",
        "X-XIAOMI-SUPPORT-REDIRECT: true",
        "Accept: */*",
        "Connection: close",
    ] + [f"{k}: {v}" for k, v in (client.extra_headers or {}).items()]
