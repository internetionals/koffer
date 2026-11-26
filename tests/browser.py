#!/usr/bin/env python3
"""Browser test (headless Firefox via WebDriver BiDi).

- logs in through the UI
- plain share: upload, download through the service worker to disk, verify
- E2E share: key offered at creation, upload encrypted in the browser,
  owner and recipient download/decrypt through the service worker to disk

Usage: python3 tests/browser.py [path/to/koffer] [path/to/firefox]
"""
import base64
import os
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(__file__))
import smoke  # noqa: E402
from bidi import Bidi  # noqa: E402

BIN = sys.argv[1] if len(sys.argv) > 1 else "target/debug/koffer"
FIREFOX = sys.argv[2] if len(sys.argv) > 2 else "/Applications/Firefox.app/Contents/MacOS/firefox"
smoke.BIN = BIN


def set_input(b, selector, value):
    b.js(f"(() => {{ const e = document.querySelector({selector!r}); e.value = {value!r}; e.dispatchEvent(new Event('input')); }})()")


def submit_visible_form(b):
    b.js("[...document.querySelectorAll('form')].find(f => !f.hidden).requestSubmit()")


def click_button(b, text):
    b.js(f"[...document.querySelectorAll('button')].find(x => x.textContent === {text!r}).click()")


def wait_file(path, size, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if os.path.exists(path) and os.path.getsize(path) == size and not os.path.exists(path + ".part"):
            return open(path, "rb").read()
        time.sleep(0.2)
    raise TimeoutError(f"{path} not downloaded ({os.listdir(os.path.dirname(path))})")


def upload_via_ui(b, name, data):
    b.wait("!!document.querySelector('#fileinput')")
    b.js(f"""(() => {{
      const bytes = Uint8Array.from(atob({base64.b64encode(data).decode()!r}), c => c.charCodeAt(0));
      const dt = new DataTransfer(); dt.items.add(new File([bytes], {name!r}));
      const i = document.querySelector('#fileinput'); i.files = dt.files; i.dispatchEvent(new Event('change'));
    }})()""")
    b.wait(f"[...document.querySelectorAll('table.files td')].some(td => td.textContent.includes({name!r}))", timeout=30)


def download_via_ui(b, dldir, name, data):
    b.wait("!!navigator.serviceWorker.controller")  # streaming path, not the in-memory fallback
    b.wait("[...document.querySelectorAll('button')].some(x => x.textContent === 'Download')", timeout=20)
    b.js("document.querySelectorAll('.flash').forEach(x => x.remove())")
    click_button(b, "Download")
    got = wait_file(os.path.join(dldir, name), len(data))
    b.wait("[...document.querySelectorAll('.flash-ok')].some(x => x.textContent.includes('checksum verified'))")
    os.remove(os.path.join(dldir, name))
    return got


def create(b, base, kind, recipient, e2e=False, manual=False, shot=None):
    b.goto(f"{base}/app/new/{kind}")
    b.wait("!!document.querySelector('form.form .chip-input input')")
    b.js(f"""(() => {{
      const f = document.querySelector('form.form');
      const r = f.querySelector('.chip-input input'); r.value = {recipient!r}; r.dispatchEvent(new Event('blur'));
      const e2e = f.querySelectorAll('input[type=checkbox]')[0];
      if (e2e.checked !== {str(e2e).lower()}) e2e.click();
      if ({str(manual).lower()}) f.querySelector('input[value=manual]').click();
    }})()""")
    if e2e and not manual:
        b.wait("!!document.querySelector('.subfield .banner-warn')")
        smoke.check("not protected by DNSSEC" in b.js("document.querySelector('.subfield .banner-warn').textContent")
                    or "could not be checked" in b.js("document.querySelector('.subfield .banner-warn').textContent"),
                    "form warns that the key email is not DANE protected")
    if shot:
        b.screenshot(shot)
    b.js("document.querySelector('form.form').requestSubmit()")
    b.wait("location.pathname.startsWith('/c/')")
    return b.js("location.pathname.slice(3)")


def firefox_prefs(prof, dldir):
    prefs = {
        "browser.download.folderList": 2, "browser.download.dir": dldir, "browser.download.useDownloadDir": True,
        "browser.download.always_ask_before_handling_new_types": False,
        "browser.helperApps.neverAsk.saveToDisk": "application/octet-stream",
        "browser.download.alwaysOpenPanel": False, "browser.download.start_downloads_in_tmp_dir": False,
    }
    with open(os.path.join(prof, "user.js"), "w") as f:
        for k, v in prefs.items():
            val = ("true" if v else "false") if isinstance(v, bool) else (f'"{v}"' if isinstance(v, str) else v)
            f.write(f'user_pref("{k}", {val});\n')


def main():
    tmp = tempfile.mkdtemp(prefix="koffer-browser-")
    with open(os.path.join(tmp, "master.key"), "w") as f:
        f.write(subprocess.check_output([BIN, "generate-key"]).decode())
    with open(os.path.join(tmp, "validate.sh"), "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    srv = smoke.Server(tmp)
    prof, dldir = os.path.join(tmp, "profile"), os.path.join(tmp, "downloads")
    os.makedirs(prof)
    os.makedirs(dldir)
    firefox_prefs(prof, dldir)
    b = Bidi(FIREFOX, prof)
    try:
        print("login via UI")
        b.goto(srv.base + "/")
        b.wait("!!document.querySelector('#code')")
        b.js("localStorage.setItem('koffer.lang', 'en')")
        b.goto(srv.base + "/login")
        b.wait("!!document.querySelector('#email')")
        b.screenshot(os.path.join(tmp, "login.png"))
        set_input(b, "#email", "alice@example.com")
        submit_visible_form(b)
        b.wait("!document.querySelector('#otp').closest('form').hidden")
        set_input(b, "#otp", srv.last_code("alice@example.com"))
        submit_visible_form(b)
        b.wait("location.pathname === '/app'")
        smoke.check(True, "logged in")

        print("plain share, service worker download")
        plain = os.urandom(300_000)
        code = create(b, srv.base, "share", "dave@partner.org")
        upload_via_ui(b, "report.bin", plain)
        time.sleep(1)
        b.goto(f"{srv.base}/c/{code}")  # reload once validation has finished
        got = download_via_ui(b, dldir, "report.bin", plain)
        smoke.check(got == plain, "plain file streamed to disk and verified")
        blobs = [os.path.join(dp, f) for dp, _, fs in os.walk(os.path.join(tmp, "data", "blobs")) for f in fs]
        with open(blobs[0], "r+b") as f:  # corrupt the stored (encrypted) blob in the middle
            f.seek(150_000)
            byte = f.read(1)
            f.seek(150_000)
            f.write(bytes([byte[0] ^ 1]))
        b.js("document.querySelectorAll('.flash').forEach(x => x.remove())")
        click_button(b, "Download")
        b.wait("[...document.querySelectorAll('.flash-error')].some(x => x.textContent.includes('failed'))", timeout=30)
        time.sleep(3)
        # Firefox may leave its usual remains of an interrupted download (an empty placeholder under the
        # final name plus a .part file), but never a completed file with (corrupted) content.
        left = {f: os.path.getsize(os.path.join(dldir, f)) for f in os.listdir(dldir)}
        smoke.check(left.get("report.bin", 0) == 0 and all(f == "report.bin" or f.endswith(".part") for f in left),
                    f"corrupted download is never completed {left}")
        for f in left:
            os.remove(os.path.join(dldir, f))

        print("multiple recipients")
        mcode = create(b, srv.base, "share", "ann@partner.org, ben@partner.org", shot=os.path.join(tmp, "form.png"))
        smoke.check(b.js("document.querySelector('h1').textContent") == "Locker shared with ann@partner.org, ben@partner.org",
                    "two recipients from one comma separated entry")
        b.js("document.querySelector('button[aria-label=Manage]').click()")
        b.wait("document.querySelectorAll('dialog[open] .rlist li').length === 2")
        b.js("""(() => { const i = document.querySelector('dialog[open] .add-row input'); i.value = 'cat@partner.org';
                 [...document.querySelectorAll('dialog[open] button')].find(x => x.textContent === 'Add').click(); })()""")
        b.wait("document.querySelectorAll('dialog[open] .rlist li').length === 3")
        smoke.check("not notified yet" in b.js("document.querySelectorAll('dialog[open] .rlist li')[2].textContent"),
                    "recipient added from the manage modal, not yet notified")
        smoke.check(b.js("[...document.querySelectorAll('dialog[open] label')].filter(l => l.textContent === 'Maximum number of files' && l.offsetParent).length") == 0,
                    "upload limits hidden while recipient uploads are off")
        b.screenshot(os.path.join(tmp, "recipients.png"))
        b.js("document.querySelector('dialog[open]').close()")

        print("e2e share")
        data = os.urandom(200_000)  # > 3 encrypted chunks of 64 KiB
        code = create(b, srv.base, "share", "bob@partner.org", e2e=True)
        b.wait("!!document.querySelector('.keyreveal') && !document.querySelector('.keyreveal').hidden")
        key = b.js("document.querySelector('.keyreveal .keyvalue').textContent")
        smoke.check(len(key) == 43, f"key offered to the sender at creation ({code})")
        smoke.check(b.js("[...document.querySelectorAll('.keyreveal button')].map(x => x.textContent).join('|')")
                    == "Copy key|Copy link with key|Download key file", "copy / link / key file actions offered")
        smoke.check(not b.js("document.getElementById('app').textContent.includes('Loading')"), "no lingering Loading placeholder")
        upload_via_ui(b, "geheim.bin", data)
        got = download_via_ui(b, dldir, "geheim.bin", data)
        smoke.check(got == data, "owner: decrypted while streaming to disk")

        print("manage modal")
        b.js("document.querySelector('button[aria-label=Manage]').click()")
        b.wait("!!document.querySelector('dialog[open] form')")
        b.screenshot(os.path.join(tmp, "manage.png"))
        b.js("(() => { const f = document.querySelector('dialog[open] form'); f.querySelector('input[type=number]').value = 7; f.requestSubmit(); })()")
        b.wait("!document.querySelector('dialog[open]') && [...document.querySelectorAll('.flash-ok')].some(x => x.textContent.includes('Saved.'))")
        b.wait("[...document.querySelectorAll('.facts dd')].some(x => x.textContent === '7')")
        smoke.check(True, "cogwheel opens the manage modal; saving closes it and updates the locker")
        b.screenshot(os.path.join(tmp, "locker.png"))

        click_button(b, "Send to recipients")
        b.wait("!!document.querySelector('dialog[open]')")
        smoke.check("may not be transferred securely" in b.js("document.querySelector('dialog').textContent"), "send asks for confirmation")
        click_button(b, "Send key by email anyway")
        b.wait("[...document.querySelectorAll('.flash-ok')].some(x => x.textContent.includes('Email sent'))")
        mail = [body for to, _, body in srv.blocks() if to == "bob@partner.org"][-1]
        smoke.check(f"#k={key}" in mail, "key-in-link delivery: link in the email carries the key")

        print("recipient")
        b.js("fetch('/api/auth/logout', {method: 'POST', headers: {'X-Koffer': '1'}})")
        b.js("localStorage.clear(); localStorage.setItem('koffer.lang', 'en')")  # a different device
        time.sleep(0.5)
        b.goto(f"{srv.base}/c/{code}#k={key}")
        b.wait("!!document.querySelector('input[type=email]')")
        smoke.check(b.js("location.hash") == "", "key removed from the address bar")
        b.js("(() => { const e = document.querySelector('input[type=email]'); e.value = 'bob@partner.org'; e.closest('form').requestSubmit(); })()")
        b.wait("!!document.querySelector('.otp') && !document.querySelector('.otp').closest('form').hidden")
        b.js(f"(() => {{ const e = document.querySelector('.otp'); e.value = '{srv.last_code('bob@partner.org')}'; e.closest('form').requestSubmit(); }})()")
        b.wait("!!document.querySelector('.badge-ok')")
        smoke.check(b.js("!document.querySelector('.keyreveal')"), "recipient is not shown key management")
        got = download_via_ui(b, dldir, "geheim.bin", data)
        smoke.check(got == data, "recipient: decrypted while streaming to disk")
        smoke.check(b.js("!!document.querySelector('.banner-warn')"), "E2E not-validated banner shown")
        b.screenshot(os.path.join(tmp, "recipient.png"))
        errors = [c for c in b.console() if c and "error" in c.lower()]
        smoke.check(not errors, f"no console errors {errors}")
        print("screenshot:", os.path.join(tmp, "recipient.png"))
    finally:
        b.close()
        srv.stop()
    print("ALL OK")


if __name__ == "__main__":
    main()
