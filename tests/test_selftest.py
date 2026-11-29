#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline self-test for the gallery SDK — no network, no credentials needed."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import gallery_auth as ga
import gallery_client as gc


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)
    print("  ok -", msg)


def main():
    print("[gallery_auth] signing chain")
    # base64 of a 16-byte key ("0123456789abcdef")
    ssec = "MDEyMzQ1Njc4OWFiY2RlZg=="
    sig = ga.sign("GET", "/mic/gallery/pc/v3/user/full",
                  {"_count": "1", "limit": "2"}, ssec)
    check(len(sig) == 28 and sig.endswith("="), f"SHA1+b64 signature: {sig}")

    ct = "Hello, 小米云相册!"
    c = ga.enc(ct, ssec)
    check(ga.dec(c, ssec) == ct, "AES-CBC encrypt/decrypt round-trip")

    framed = "8\r\nABCDEFGH\r\n4\r\nijkl\r\n"
    check(ga._deframe(framed) == "ABCDEFGHijkl", "hex-length deframing")

    print("[gallery_client] endpoint constants")
    check(gc.BASE == "/mic/gallery/pc/v3/user", "BASE path")
    check(gc.HOST == "galleryapi.micloud.xiaomi.net", "gallery host")

    api = gc.GalleryApi.__new__(gc.GalleryApi)
    calls = []

    class FakeClient:
        def get(self, path, params=None):
            calls.append(("GET", path, params))
            return {"code": 0}

        def post_form(self, path, params):
            calls.append(("POST", path, params))
            return {"code": 0}

    api.cli = FakeClient()
    api.list_all(sync_tag="42", limit=7, sync_extra_info="x")
    method, path, params = calls[-1]
    check(method == "GET" and path == gc.BASE + "/full", "list_all endpoint")
    check(params["syncTag"] == "42" and params["limit"] == "7"
          and params["syncExtraInfo"] == "x", "list_all pagination params")

    api.list_deleted(sync_tag="9")
    check(calls[-1][1] == gc.BASE + "/full/deleted/list", "deleted list endpoint")

    api.query_galleries(["a", "b"])
    check(calls[-1][2]["ids"] == "a,b", "galleries ids join")

    api.quota()
    check(calls[-1][1] == gc.BASE + "/quota", "quota endpoint")

    api.get_storage("abc")
    check(calls[-1][1] == gc.BASE + "/full/abc/storage", "image storage endpoint")
    api.get_storage("abc", video=True)
    check(calls[-1][1] == gc.BASE + "/full/video/abc/storage", "video storage endpoint")
    api.get_video_playinfo("abc")
    check(calls[-1][1] == gc.BASE + "/full/video/abc/playinfo", "playinfo endpoint")

    api.create_album("测试")
    check(calls[-1][0] == "POST" and calls[-1][1] == gc.BASE + "/full/album",
          "create album endpoint")

    api.batch_delete([{"id": "i1", "tag": "0"}])
    check(calls[-1][1] == gc.BASE + "/full/image/batchdelete", "batch delete endpoint")

    print("ALL OK (offline)")


if __name__ == "__main__":
    main()
