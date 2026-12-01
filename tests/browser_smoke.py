"""Automated local WebAuthn smoke test with a software virtual authenticator.
Requires Chromium and Playwright; does not test real devices, biometric UI or sync."""
import os, socket, subprocess, sys, tempfile, time, shutil
from playwright.sync_api import sync_playwright

def main():
  # Refuse to interact with any already-running service.
  with socket.socket() as check:
    if check.connect_ex(('127.0.0.1', 5000)) == 0:
      raise SystemExit('Port 5000 is occupied; stop the other server first.')
  with tempfile.TemporaryDirectory() as d:
    env=os.environ.copy();env.update(LAB_DB=os.path.join(d,'lab.sqlite3'),LAB_PORT='5000')
    p=subprocess.Popen([sys.executable,'app.py'],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
      with sync_playwright() as q:
        browser=q.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH') or shutil.which('chromium') or shutil.which('chromium-browser') or shutil.which('google-chrome'),headless=True,args=['--no-sandbox'])
        page=browser.new_page(); cdp=page.context.new_cdp_session(page)
        cdp.send('WebAuthn.enable'); cdp.send('WebAuthn.addVirtualAuthenticator',{'options':{'protocol':'ctap2','transport':'internal','hasResidentKey':True,'hasUserVerification':True,'isUserVerified':True}})
        for _ in range(30):
          if p.poll() is not None: raise RuntimeError('Lab server exited during startup')
          try: page.goto('http://localhost:5000', timeout=1000);break
          except Exception: time.sleep(.2)
        else: raise RuntimeError('Server did not start')
        page.fill('#password','local-password')
        def press(button,expected):
          page.click(button); page.wait_for_function('(expected)=>document.querySelector("#output").textContent.includes(expected)',arg=expected,timeout=10000)
          print(button,expected)
        press('#setup','"ok": true'); press('#passwordLogin','totp_enrolled');press('#register','Registration verified');press('#logout','"ok": true')
        press('#passkeyLogin','Authentication verified');press('#logout','"ok": true');press('#badOrigin','Unexpected client data origin');press('#badRp','SecurityError')
        browser.close()
    finally:
      p.terminate();p.wait(timeout=5)
if __name__=='__main__':main()
