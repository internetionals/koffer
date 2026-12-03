#!/usr/bin/env python3
"""End-to-end smoke test against a real koffer binary (stdlib only).

Usage: python3 tests/smoke.py [path/to/koffer]

Starts the service on a random port with a temporary data directory, no SMTP
(OTP codes are read from the log), a master key and a validation command, and
exercises login, shares, invites, chunked uploads, validation, downloads,
limits, security headers and encryption at rest.
"""
import base64
import hashlib
import http.cookiejar
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/debug/koffer"
CHUNK = 64 * 1024


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Client:
    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def req(self, method, path, body=None, headers=None, raw=False, csrf=True):
        h = {"X-Koffer": "1"} if csrf else {}
        h.update(headers or {})
        data = None
        if body is not None and not isinstance(body, bytes):
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        elif isinstance(body, bytes):
            data = body
        r = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            resp = self.opener.open(r)
            status, payload, hdrs = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as e:
            status, payload, hdrs = e.code, e.read(), e.headers
        if raw:
            return status, payload, hdrs
        try:
            return status, json.loads(payload or b"{}"), hdrs
        except ValueError:
            return status, payload, hdrs


def check(cond, msg):
    if not cond:
        raise AssertionError(msg)
    print("  ok -", msg)


class Server:
    def __init__(self, tmp, extra_env=None, key=True):
        self.tmp = tmp
        self.port = free_port()
        self.log_path = os.path.join(tmp, "server.log")
        env = dict(os.environ)
        env.update({
            "KOFFER_LISTEN": f"127.0.0.1:{self.port}",
            "KOFFER_DATA_DIR": os.path.join(tmp, "data"),
            "KOFFER_BASE_URL": f"http://127.0.0.1:{self.port}",
            "KOFFER_ALLOWED_USERS": "*@example.com",
            "KOFFER_ALLOWED_RECIPIENTS": "*",
            "KOFFER_COOKIE_SECURE": "false",
            "KOFFER_HSTS": "false",
            "KOFFER_CHUNK_SIZE": str(CHUNK),
            "KOFFER_VALIDATE_COMMAND": f"/bin/sh {os.path.join(tmp, 'validate.sh')}",
            "KOFFER_NOTIFY_DELAY": "1s",
            "KOFFER_CLEANUP_INTERVAL": "1s",
            "KOFFER_LOG": "info",
            "KOFFER_DNS_RESOLVER": "127.0.0.1:9",  # unreachable: DANE cannot be verified
            "KOFFER_SECURE_MAIL_DOMAINS": "trusted.example",
            "KOFFER_SECURE_ALLOWED_USER_DOMAINS": "true",
        })
        if key:
            env["KOFFER_MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
        env.update(extra_env or {})
        self.log = open(self.log_path, "a")
        self.proc = subprocess.Popen([BIN], env=env, stdout=self.log, stderr=subprocess.STDOUT)
        self.base = f"http://127.0.0.1:{self.port}"
        for _ in range(100):
            try:
                urllib.request.urlopen(self.base + "/healthz")
                return
            except Exception:
                if self.proc.poll() is not None:
                    raise RuntimeError("server exited:\n" + open(self.log_path).read())
                time.sleep(0.1)
        raise RuntimeError("server did not start")

    def stop(self):
        self.proc.terminate()
        self.proc.wait(10)
        self.log.close()

    def blocks(self):
        """(recipient, subject, body) of every email written to the log."""
        text = open(self.log_path).read()
        out = []
        for b in text.split("SMTP not configured, email not sent:")[1:]:
            m = re.search(r"\sto=\"?([^\"\s]+)\"? subject=\"?([^\"\n]*)", b)
            if m:
                out.append((m.group(1), m.group(2), b[:m.start()]))
        return out

    def last_code(self, email, timeout=5):
        """Read the most recent OTP for an address from the log."""
        end = time.time() + timeout
        while time.time() < end:
            for to, _, body in reversed(self.blocks()):
                m = re.search(r"^\s+(\d{8})\s*$", body, re.M)
                if to == email and m:
                    return m.group(1)
            time.sleep(0.1)
        raise AssertionError("no code in log for " + email)

    def mails_to(self, email):
        return [(to, subj) for to, subj, _ in self.blocks() if to == email]


def login(srv, email):
    c = Client(srv.base)
    st, _, _ = c.req("POST", "/api/auth/request", {"email": email, "lang": "en"})
    assert st == 202, st
    code = srv.last_code(email)
    st, body, hdrs = c.req("POST", "/api/auth/verify", {"email": email, "code": code})
    assert st == 200, (st, body)
    return c


def upload(c, code, name, data, e2e_salt=None):
    st, up, _ = c.req("POST", f"/api/c/{code}/uploads", {"name": name, "size": len(data), "content_type": "text/plain", "e2e_salt": e2e_salt})
    if st != 201:
        return st, up
    for i in range(up["chunk_count"]):
        chunk = data[i * CHUNK:(i + 1) * CHUNK]
        st, body, _ = c.req("PUT", f"/api/uploads/{up['id']}/chunks/{i}", chunk,
                            headers={"X-Chunk-Sha256": hashlib.sha256(chunk).hexdigest(), "Content-Type": "application/octet-stream"})
        assert st == 204, (st, body)
    return c.req("POST", f"/api/uploads/{up['id']}/complete", {"sha256": hashlib.sha256(data).hexdigest()})[:2]


def key_check(key):
    import hmac
    raw = base64.urlsafe_b64decode(key + "=" * (-len(key) % 4))
    return base64.urlsafe_b64encode(hmac.new(raw, b"koffer-key-check-v1", hashlib.sha256).digest()).rstrip(b"=").decode()


def wait_validation(c, code, fid, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        st, v, _ = c.req("GET", f"/api/c/{code}")
        f = next(f for f in v["files"] if f["id"] == fid)
        if f["validation"] not in ("pending", "running"):
            return f
        time.sleep(0.2)
    raise AssertionError("validation did not finish")


def main():
    tmp = tempfile.mkdtemp(prefix="koffer-smoke-")
    with open(os.path.join(tmp, "master.key"), "w") as f:
        f.write(subprocess.check_output([BIN, "generate-key"]).decode())
    with open(os.path.join(tmp, "validate.sh"), "w") as f:
        f.write('#!/bin/sh\n# $1 = blob path, $2 = original filename\nif grep -q EICAR "$1"; then echo "infected: $2"; exit 1; fi\necho clean\nexit 0\n')
    srv = Server(tmp)
    try:
        print("security headers / static")
        anon = Client(srv.base)
        st, body, h = anon.req("GET", "/", raw=True)
        check(st == 200 and b"/static/app.js" in body, "index served")
        fav = re.search(rb'href="(/favicon\.svg\?v=[0-9a-f]{12})"', body)
        check(fav is not None, "favicon linked with its version")
        st, _, h = anon.req("GET", fav.group(1).decode(), raw=True)
        st2, _, h2 = anon.req("GET", "/favicon.svg", raw=True)
        check(st == st2 == 200 and "immutable" in h["cache-control"] and h2["cache-control"] == "public, max-age=3600",
              "versioned favicon cached for good, unversioned briefly")
        check("require-trusted-types-for 'script'" in h["content-security-policy"], "strict CSP with trusted types")
        check(h["x-frame-options"] == "DENY" and h["referrer-policy"] == "no-referrer", "frame/referrer headers")
        st, _, _ = anon.req("GET", "/c/ABCD-EFGH-JKMN-PQRS", raw=True)
        check(st == 200, "SPA fallback for /c/<code>")
        st, body, _ = anon.req("POST", "/api/auth/request", {"email": "a@example.com"}, csrf=False)
        check(st == 403 and body["error"] == "csrf", "CSRF header required")
        st, body, _ = anon.req("GET", "/api/me")
        check(st == 401, "me requires login")

        print("login")
        st, _, _ = anon.req("POST", "/api/auth/request", {"email": "mallory@evil.org"})
        check(st == 202, "disallowed address gets the same response")
        owner = login(srv, "alice@example.com")
        st, me, _ = owner.req("GET", "/api/me")
        check(st == 200 and me["email"] == "alice@example.com", "logged in")
        check(me["expires_at"] - time.time() <= 3601, "session lifetime 1h")

        print("share")
        st, ctx, _ = owner.req("POST", "/api/lockers", {"kind": "share", "recipient_email": "bob@partner.org", "max_downloads": 2, "message": "hi"})
        check(st == 201, f"share created {st} {ctx}")
        code = ctx["code"]
        check(re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){3}", code) is not None, f"code format {code}")
        data = os.urandom(3 * CHUNK + 123)
        st, f = upload(owner, code, "report.txt", data)
        check(st == 201 and f["validation"] == "pending", "chunked upload accepted, validation pending")
        fid = f["id"]
        # Wrong checksum is rejected
        st, up, _ = owner.req("POST", f"/api/c/{code}/uploads", {"name": "x.txt", "size": 10})
        st, body, _ = owner.req("PUT", f"/api/uploads/{up['id']}/chunks/0", b"0123456789", headers={"X-Chunk-Sha256": "00" * 32})
        check(st == 422, "bad chunk checksum rejected")
        st, body, _ = owner.req("PUT", f"/api/uploads/{up['id']}/chunks/0", b"0123456789", headers={"X-Chunk-Sha256": hashlib.sha256(b"0123456789").hexdigest()})
        st, body, _ = owner.req("POST", f"/api/uploads/{up['id']}/complete", {"sha256": "ab" * 32})
        check(st == 422 and body["error"] == "checksum_mismatch", "bad file checksum rejected")
        fv = wait_validation(owner, code, fid)
        check(fv["validation"] == "passed", "validation passed")
        tmpfiles = os.listdir(os.path.join(tmp, "data", "tmp"))
        check(not tmpfiles, f"no plaintext left in tmp ({tmpfiles})")

        print("encryption at rest")
        blob = open(os.path.join(tmp, "data", "blobs", fid[:2], fid), "rb").read()
        check(blob[:8] == b"KOFFER1\0" and data[:64] not in blob, "blob is encrypted")
        check(open(os.path.join(tmp, "data", "koffer.db"), "rb").read(16) != b"SQLite format 3\0", "database is encrypted")

        st, body, _ = owner.req("POST", f"/api/c/{code}/uploads", {"name": "evil.exe", "size": 5, "content_type": "x"})
        st2, ctx2, _ = owner.req("PATCH", f"/api/lockers/{code}", {"allowed_extensions": "txt,pdf"})
        st, body, _ = owner.req("POST", f"/api/c/{code}/uploads", {"name": "evil.exe", "size": 5})
        check(st == 400 and body["error"] == "extension_not_allowed", "extension allowlist enforced")
        owner.req("PATCH", f"/api/lockers/{code}", {"filename_regex": r"^[a-z]+\.txt$"})
        st, body, _ = owner.req("POST", f"/api/c/{code}/uploads", {"name": "Bad Name.txt", "size": 5})
        check(st == 400 and body["error"] == "filename_not_allowed", "filename regex enforced")
        st, f2 = upload(owner, code, "eicar.txt", b"X5O!P%@AP EICAR test")
        f2v = wait_validation(owner, code, f2["id"])
        check(f2v["validation"] == "failed", "malicious file rejected by validator")

        st, body, _ = owner.req("POST", f"/api/lockers/{code}/notify", {})
        check(st == 200 and body["recipients"][0]["notified_at"] and not body["pending_recipients"], "share email sent")

        print("recipient")
        guest = Client(srv.base)
        st, body, _ = guest.req("POST", f"/api/c/{code.lower().replace('-', '%20')}/open", {})
        check(st == 200 and body.get("verify"), "code normalised; verification requested")
        st, body, _ = guest.req("GET", f"/api/c/{code}")
        check(st == 401, "no access before verification")
        guest.req("POST", f"/api/c/{code}/otp", {"email": "eve@partner.org"})
        guest.req("POST", f"/api/c/{code}/otp", {"email": "bob@partner.org"})
        otp = srv.last_code("bob@partner.org")
        st, body, _ = guest.req("POST", f"/api/c/{code}/verify", {"email": "eve@partner.org", "code": otp})
        check(st == 400, "other address cannot use the code")
        st, view, _ = guest.req("POST", f"/api/c/{code}/verify", {"email": "bob@partner.org", "code": otp})
        check(st == 200 and view["role"] == "recipient" and not view["perms"]["upload"], "recipient verified, download only")
        st, body, _ = guest.req("POST", f"/api/c/{code}/uploads", {"name": "a.txt", "size": 1})
        check(st == 403, "recipient cannot upload to a share")
        st, t, _ = guest.req("POST", f"/api/c/{code}/files/{fid}/ticket", {})
        check(st == 200 and not t["unsafe"], "download ticket")
        st, got, h = guest.req("GET", t["url"], raw=True)
        check(st == 200 and got == data, "download matches")
        check(h["x-checksum-sha256"] == hashlib.sha256(data).hexdigest() and h["content-disposition"].startswith("attachment"), "checksum + attachment headers")
        st, part, h = guest.req("GET", t["url"], headers={"Range": f"bytes={CHUNK - 5}-{CHUNK + 4}"}, raw=True)
        check(st == 206 and part == data[CHUNK - 5:CHUNK + 5], "range request across encrypted segments")
        st, body, _ = guest.req("POST", f"/api/c/{code}/files/{f2['id']}/ticket", {"unsafe": True})
        check(st == 403 and body["error"] == "validation_failed", "recipient cannot fetch rejected file")
        st, t2, _ = owner.req("POST", f"/api/c/{code}/files/{f2['id']}/ticket", {})
        check(st == 409, "owner needs explicit unsafe flag")
        st, t2, _ = owner.req("POST", f"/api/c/{code}/files/{f2['id']}/ticket", {"unsafe": True})
        st, _, h = owner.req("GET", t2["url"], raw=True)
        check('.unsafe"' in h["content-disposition"], "unsafe download gets .unsafe extension")
        guest.req("POST", f"/api/c/{code}/files/{fid}/ticket", {})
        st, body, _ = guest.req("POST", f"/api/c/{code}/files/{fid}/ticket", {})
        check(st == 403 and body["error"] == "download_limit", "download limit enforced")
        owner.req("PATCH", f"/api/lockers/{code}", {"max_downloads": 5})
        st, _, _ = guest.req("POST", f"/api/c/{code}/files/{fid}/ticket", {})
        check(st == 200, "owner can re-enable downloads")
        owner.req("PATCH", f"/api/lockers/{code}", {"revoked": True})
        st, _, _ = guest.req("GET", f"/api/c/{code}")
        check(st == 401, "revocation closes guest access")
        st, body, _ = owner.req("PATCH", f"/api/lockers/{code}", {"expires_at": int(time.time()) + 365 * 86400})
        check(st == 400 and body["error"] == "period_too_long", "retention hard limit enforced")

        print("invite")
        st, inv, _ = owner.req("POST", "/api/lockers", {"kind": "invite", "recipient_email": "carol@partner.org", "max_files": 2,
                                                          "quota_bytes": 300000, "send": True, "allow_delete": True, "max_downloads": 1})
        check(st == 201 and inv["recipients"][0]["notified_at"], "invite created and sent")
        icode = inv["code"]
        up = Client(srv.base)
        up.req("POST", f"/api/c/{icode}/otp", {"email": "carol@partner.org"})
        st, view, _ = up.req("POST", f"/api/c/{icode}/verify", {"email": "carol@partner.org", "code": srv.last_code("carol@partner.org")})
        check(view["perms"]["upload"] and not view["perms"]["download"], "uploader may upload but not download")
        st, body, _ = up.req("POST", f"/api/c/{icode}/files/x/ticket", {})
        check(st == 403, "uploader download refused when not allowed")
        st, body = upload(up, icode, "big.bin", os.urandom(310000))
        check(st == 400 and body["error"] == "quota_exceeded", "quota enforced")
        st, a = upload(up, icode, "a.txt", b"hello")
        st, b = upload(up, icode, "b.txt", b"world")
        st, body = upload(up, icode, "c.txt", b"!")
        check(st == 400 and body["error"] == "max_files_reached", "max files enforced")
        st, _, _ = up.req("DELETE", f"/api/c/{icode}/files/{a['id']}")
        check(st == 200, "uploader may delete (allowed)")
        owner.req("PATCH", f"/api/lockers/{icode}", {"allow_download": True})
        wait_validation(owner, icode, b["id"])
        st, _, _ = up.req("POST", f"/api/c/{icode}/files/{b['id']}/ticket", {})
        st2, body, _ = up.req("POST", f"/api/c/{icode}/files/{b['id']}/ticket", {})
        check(st == 200 and st2 == 403 and body["error"] == "download_limit", "request: download limit applies to the uploader")
        st, _, _ = owner.req("POST", f"/api/c/{icode}/files/{b['id']}/ticket", {})
        check(st == 200, "owner downloads are not limited")
        time.sleep(3)
        check(any("uploaded" in s.lower() for _, s in srv.mails_to("alice@example.com")), "owner notified about uploads")

        print("e2e")
        salt = "AAAAAAAAAAAAAAAAAAAAAA"
        st, e2e, _ = owner.req("POST", "/api/lockers", {"kind": "share", "recipient_email": "bob@partner.org", "e2e": True,
                                                          "key_check": "x" * 43, "key_delivery": "manual"})
        check(st == 201 and e2e["e2e"], "e2e share created")
        st, body = upload(owner, e2e["code"], "plain.txt", b"x" * 40)
        check(st == 400 and body["error"] == "e2e_required", "unencrypted upload refused in e2e locker")
        st, up_, _ = owner.req("POST", f"/api/c/{e2e['code']}/uploads", {"name": "secret.txt", "size": 56, "e2e_salt": salt})
        ct = os.urandom(56)
        owner.req("PUT", f"/api/uploads/{up_['id']}/chunks/0", ct, headers={"X-Chunk-Sha256": hashlib.sha256(ct).hexdigest()})
        st, body, _ = owner.req("POST", f"/api/uploads/{up_['id']}/complete", {"sha256": hashlib.sha256(ct).hexdigest(), "e2e_meta": "AAAA"})
        check(st == 201 and body["validation"] == "skipped_e2e", "e2e file stored, validation skipped")

        print("collaboration (recipient uploads into a share)")
        st, col, _ = owner.req("POST", "/api/lockers", {"kind": "share", "recipient_email": "erin@partner.org", "allow_upload": True,
                                                         "max_files": 1, "quota_bytes": 100_000})
        check(st == 201 and col["allow_upload"], "share with recipient uploads created")
        ccode = col["code"]
        st, own = upload(owner, ccode, "owner.txt", os.urandom(150_000))
        check(st == 201, "owner uploads are not limited by the recipient quota")
        rcp = Client(srv.base)
        rcp.req("POST", f"/api/c/{ccode}/otp", {"email": "erin@partner.org"})
        st, view, _ = rcp.req("POST", f"/api/c/{ccode}/verify", {"email": "erin@partner.org", "code": srv.last_code("erin@partner.org")})
        check(view["perms"]["upload"] and view["perms"]["download"], "recipient may upload and download")
        st, mine = upload(rcp, ccode, "reply.txt", b"thanks")
        check(st == 201, "recipient uploaded a reply")
        st, body = upload(rcp, ccode, "second.txt", b"x")
        check(st == 400 and body["error"] == "max_files_reached", "recipient limited by max files")
        st, _, _ = rcp.req("DELETE", f"/api/c/{ccode}/files/{own['id']}")
        check(st == 403, "recipient cannot delete the owner's file")
        st, body, _ = rcp.req("POST", f"/api/c/{ccode}/uploads", {"name": "owner.txt", "size": 1, "replaces": own["id"]})
        check(st == 403, "recipient cannot replace the owner's file")
        st, _, _ = rcp.req("DELETE", f"/api/c/{ccode}/files/{mine['id']}")
        check(st == 200, "recipient can delete their own upload")
        upload(rcp, ccode, "reply2.txt", b"again")
        time.sleep(3)
        check(any("erin@partner.org" in subj for _, subj in srv.mails_to("alice@example.com")), "owner notified about recipient uploads")
        owner.req("PATCH", f"/api/lockers/{ccode}", {"allow_upload": False})
        st, body, _ = rcp.req("POST", f"/api/c/{ccode}/uploads", {"name": "late.txt", "size": 1})
        check(st == 403, "turning the option off stops recipient uploads")

        print("multiple recipients")
        st, mr, _ = owner.req("POST", "/api/lockers", {"kind": "share", "recipients": ["x1@partner.org", "X2@Partner.org", "x1@partner.org"],
                                                        "max_downloads": 1})
        check(st == 201 and [x["email"] for x in mr["recipients"]] == ["x1@partner.org", "x2@partner.org"], "recipients normalised and deduplicated")
        mcode = mr["code"]
        st, mf = upload(owner, mcode, "m.txt", b"multi")
        wait_validation(owner, mcode, mf["id"])
        st, mr, _ = owner.req("POST", f"/api/lockers/{mcode}/notify", {})
        check(st == 200 and len(srv.mails_to("x1@partner.org")) == 1 and len(srv.mails_to("x2@partner.org")) == 1, "each recipient emailed")
        guests = {}
        for e in ["x1@partner.org", "x2@partner.org"]:
            g = Client(srv.base)
            g.req("POST", f"/api/c/{mcode}/otp", {"email": e})
            st, v, _ = g.req("POST", f"/api/c/{mcode}/verify", {"email": e, "code": srv.last_code(e)})
            check(st == 200 and v["email"] == e and "recipients" not in v, f"{e} verified (other recipients not disclosed)")
            guests[e] = g
        st1, _, _ = guests["x1@partner.org"].req("POST", f"/api/c/{mcode}/files/{mf['id']}/ticket", {})
        st2, body, _ = guests["x1@partner.org"].req("POST", f"/api/c/{mcode}/files/{mf['id']}/ticket", {})
        st3, _, _ = guests["x2@partner.org"].req("POST", f"/api/c/{mcode}/files/{mf['id']}/ticket", {})
        check(st1 == 200 and st2 == 403 and body["error"] == "download_limit" and st3 == 200, "download limit is per recipient")
        st, v, _ = owner.req("PATCH", f"/api/lockers/{mcode}", {"add_recipients": ["x3@partner.org"]})
        check(v["pending_recipients"] == ["x3@partner.org"], "added recipient is pending")
        owner.req("POST", f"/api/lockers/{mcode}/notify", {})
        shares = lambda e: [x for x in srv.mails_to(e) if "shared files" in x[1]]  # noqa: E731
        check(len(shares("x3@partner.org")) == 1 and len(shares("x1@partner.org")) == 1, "sending again only emails pending recipients")
        st, v, _ = owner.req("PATCH", f"/api/lockers/{mcode}", {"remove_recipients": ["x2@partner.org"]})
        st2, _, _ = guests["x2@partner.org"].req("GET", f"/api/c/{mcode}")
        check(st == 200 and st2 == 401, "removed recipient loses access immediately")
        st, body, _ = owner.req("PATCH", f"/api/lockers/{mcode}", {"remove_recipients": ["x1@partner.org", "x3@partner.org"]})
        check(st == 400, "at least one recipient remains")
        st, body, _ = owner.req("POST", "/api/lockers", {"kind": "share", "recipients": [f"r{i}@partner.org" for i in range(21)]})
        check(st == 400 and body["error"] == "too_many_recipients", "maximum number of recipients enforced")
        st, inv2, _ = owner.req("POST", "/api/lockers", {"kind": "invite", "recipients": ["u1@partner.org", "u2@partner.org"]})
        for e in ["u1@partner.org", "u2@partner.org"]:
            g = Client(srv.base)
            g.req("POST", f"/api/c/{inv2['code']}/otp", {"email": e})
            g.req("POST", f"/api/c/{inv2['code']}/verify", {"email": e, "code": srv.last_code(e)})
            upload(g, inv2["code"], f"{e[:2]}.txt", b"data")
        time.sleep(3)
        check(any("u1@partner.org, u2@partner.org" in subj for _, subj in srv.mails_to("alice@example.com")),
              "upload notification names all uploaders")

        print("without email verification")
        st, me, _ = owner.req("GET", "/api/me")
        check(me["policy"]["verification_optional"], "the option is offered")
        st, nv, _ = owner.req("POST", "/api/lockers", {"kind": "share", "recipient_email": "nv@partner.org",
                                                        "require_verification": False, "max_downloads": 1})
        check(st == 201 and nv["require_verification"] is False, "share without verification created")
        nvcode = nv["code"]
        st, nf = upload(owner, nvcode, "nv.txt", b"open to the code")
        wait_validation(owner, nvcode, nf["id"])
        a1, a2 = Client(srv.base), Client(srv.base)
        st, v, _ = a1.req("POST", f"/api/c/{nvcode}/open", {})
        check(st == 200 and v["role"] == "recipient" and v["email"] == "anonymous" and "recipients" not in v,
              "opened with the code alone, as the shared anonymous recipient")
        st, v, _ = a2.req("POST", f"/api/c/{nvcode}/open", {})
        st1, _, _ = a1.req("POST", f"/api/c/{nvcode}/files/{nf['id']}/ticket", {})
        st2, body, _ = a2.req("POST", f"/api/c/{nvcode}/files/{nf['id']}/ticket", {})
        check(st1 == 200 and st2 == 403 and body["error"] == "download_limit", "everyone without verification shares one download allowance")
        st, _, _ = owner.req("POST", f"/api/c/{nvcode}/files/{nf['id']}/ticket", {})
        check(st == 200, "the owner is not limited")
        st, _, _ = a1.req("PATCH", f"/api/lockers/{nvcode}", {"require_verification": True})
        check(st == 401, "changing settings needs the owner's login")
        st, v, _ = owner.req("PATCH", f"/api/lockers/{nvcode}", {"require_verification": True})
        st2, _, _ = a1.req("GET", f"/api/c/{nvcode}")
        st3, body, _ = Client(srv.base).req("POST", f"/api/c/{nvcode}/open", {})
        check(st == 200 and v["require_verification"] and st2 == 401 and body.get("verify"),
              "turning verification on ends anonymous access")
        st, niv, _ = owner.req("POST", "/api/lockers", {"kind": "invite", "recipient_email": "nv@partner.org", "require_verification": False})
        g = Client(srv.base)
        g.req("POST", f"/api/c/{niv['code']}/open", {})
        st, body = upload(g, niv["code"], "anon.txt", b"from someone with the code")
        st2, v, _ = owner.req("GET", f"/api/lockers/{niv['code']}")
        check(st == 201 and [f["uploaded_by"] for f in v["files"]] == ["anonymous"], "request without verification accepts uploads")

        print("key by email / DANE")
        for email, status, reason in [("bob@partner.org", "unverified", "lookup_failed"),
                                      ("x@trusted.example", "trusted", "secure_domain"),
                                      ("colleague@example.com", "trusted", "allowed_user_domain")]:
            st, v, _ = owner.req("GET", f"/api/mail-security?email={email}")
            check(st == 200 and (v["status"], v["reason"]) == (status, reason), f"mail security {email}: {status}/{reason}")
        key = base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()
        kc = key_check(key)
        before = len(owner.req("GET", "/api/lockers")[1]["lockers"])
        inv_req = {"kind": "invite", "recipient_email": "bob@partner.org", "e2e": True, "key_check": kc,
                   "key_delivery": "email", "key": key, "send": True}
        st, body, _ = owner.req("POST", "/api/lockers", inv_req)
        check(st == 409 and body["error"] == "insecure_key_delivery" and body["message"] == "bob@partner.org:lookup_failed",
              "emailing a key to an unverified domain needs acknowledgement")
        check(len(owner.req("GET", "/api/lockers")[1]["lockers"]) == before, "nothing created without acknowledgement")
        st, body, _ = owner.req("POST", "/api/lockers", dict(inv_req, accept_insecure_key_delivery=True))
        check(st == 201 and any(f"#k={key}" in b for to, _, b in srv.blocks() if to == "bob@partner.org"), "sent after acknowledgement")
        st, body, _ = owner.req("POST", "/api/lockers", dict(inv_req, recipient_email="x@trusted.example"))
        check(st == 201, "no acknowledgement needed for a secure domain")
        st, body, _ = owner.req("POST", "/api/lockers", dict(inv_req, recipient_email=None, recipients=["y@trusted.example", "z@partner.org"]))
        check(st == 409 and body["message"] == "z@partner.org:lookup_failed", "every recipient is checked; only unverified ones are reported")
        st, sh, _ = owner.req("POST", "/api/lockers", dict(inv_req, kind="share", send=False))
        st, body, _ = owner.req("POST", f"/api/lockers/{sh['code']}/notify", {"key": key})
        check(st == 409, "share notification with key also needs acknowledgement")
        st, body, _ = owner.req("POST", f"/api/lockers/{sh['code']}/notify", {"key": key, "accept_insecure_key_delivery": True})
        check(st == 200, "share notification sent after acknowledgement")
        log = open(srv.log_path).read()
        check("key_email_insecure_acknowledged" in log and "reason=lookup_failed" in log, "acknowledgement recorded in audit log")

        print("cleanup")
        owner.req("DELETE", f"/api/lockers/{code}")
        check(not os.path.exists(os.path.join(tmp, "data", "blobs", fid[:2], fid)), "deleting a locker removes blobs")
        st, _, _ = owner.req("POST", "/api/auth/logout", {})
        st, _, _ = owner.req("GET", "/api/me")
        check(st == 401, "logout")
    finally:
        srv.stop()

    print("policy: verification cannot be turned off")
    tmp2 = tempfile.mkdtemp(prefix="koffer-smoke-")
    shutil.copy(os.path.join(tmp, "validate.sh"), tmp2)
    srv2 = Server(tmp2, {"KOFFER_ALLOW_UNVERIFIED_LOCKERS": "false"}, key=False)
    try:
        owner = login(srv2, "alice@example.com")
        st, me, _ = owner.req("GET", "/api/me")
        check(not me["policy"]["verification_optional"], "the option is not offered")
        st, body, _ = owner.req("POST", "/api/lockers", {"kind": "share", "recipient_email": "nv@partner.org", "require_verification": False})
        check(st == 400 and body["error"] == "verification_mandatory", "a locker without verification is refused")
    finally:
        srv2.stop()
        shutil.rmtree(tmp2)

    print("restart")
    open(os.path.join(tmp, "master.key"), "w").write(subprocess.check_output([BIN, "generate-key"]).decode())
    try:
        Server(tmp).stop()
        raise AssertionError("started with wrong key")
    except RuntimeError as e:
        check("cannot read database" in str(e), "wrong master key refused")
    shutil.rmtree(tmp)
    print("ALL OK")


if __name__ == "__main__":
    main()
