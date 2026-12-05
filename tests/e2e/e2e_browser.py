import re
from playwright.sync_api import sync_playwright
BASE="http://127.0.0.1:8787/"
res={}
def ok(name,cond,info=""):
    res[name]=bool(cond); print(("PASS" if cond else "FAIL"),name,info)
with sync_playwright() as p:
    b=p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox"])
    pg=b.new_page(viewport={"width":1280,"height":1000},accept_downloads=True)
    errs=[]; pg.on("pageerror",lambda e:errs.append(str(e))); pg.on("console",lambda m: errs.append(m.text) if m.type=="error" else None)
    pg.goto(BASE); pg.wait_for_timeout(800)
    views=["dashboard","crypto","sign","ciphers","password","sensitive","ai","strex","settings"]
    for v in views:
        pg.click(f"button[data-view={v}]"); pg.wait_for_timeout(500)
        ok("view:"+v, pg.locator(f"#view-{v}").is_visible())
    # crypto
    pg.click("button[data-view=crypto]")
    pg.set_input_files("#crypto-file","/tmp/svdemo5/in/secret.txt"); pg.fill("#crypto-password","Str0ng!Pass-9x")
    pg.click("#crypto-form button[type=submit]"); pg.wait_for_timeout(1500)
    t=pg.inner_text("#crypto-result"); print("  enc result:",t[:120].replace("\n"," | "))
    link=pg.locator("#crypto-result a").first
    ok("crypto encrypt + download link", link.count()>0)
    href=link.get_attribute("href"); enc=pg.request.get(BASE.rstrip("/")+href) if href.startswith("/") else pg.request.get(href)
    open("/tmp/svdemo5/secret.txt.enc","wb").write(enc.body()); ok("encrypted file differs from plain", enc.body()!=open("/tmp/svdemo5/in/secret.txt","rb").read(), str(len(enc.body())))
    pg.click("button.seg-btn[data-mode=decrypt]")
    pg.set_input_files("#crypto-file","/tmp/svdemo5/secret.txt.enc"); pg.fill("#crypto-password","wrong-password")
    pg.click("#crypto-form button[type=submit]"); pg.wait_for_timeout(1500)
    ok("decrypt wrong password rejected", pg.locator("#crypto-result.err, #crypto-result .err").count()>0 or "link" not in pg.inner_html("#crypto-result") and pg.locator("#crypto-result a").count()==0, pg.inner_text("#crypto-result")[:80])
    pg.fill("#crypto-password","Str0ng!Pass-9x"); pg.click("#crypto-form button[type=submit]"); pg.wait_for_timeout(1500)
    l2=pg.locator("#crypto-result a").first
    if l2.count():
        h=l2.get_attribute("href"); body=pg.request.get(BASE.rstrip("/")+h).body()
        ok("decrypt right password roundtrip", body==open("/tmp/svdemo5/in/secret.txt","rb").read())
    else: ok("decrypt right password roundtrip",False,pg.inner_text("#crypto-result")[:100])
    # sign
    pg.click("button[data-view=sign]")
    pg.fill("#key-name","tester"); pg.fill("#key-pass","Sig-pass-123!")
    pg.click("#keys-form button[type=submit]"); pg.wait_for_timeout(2500)
    ok("keygen", pg.locator("#sign-key option").count()>0, pg.inner_text("#view-sign")[:0])
    pg.set_input_files("#sign-file","/tmp/svdemo5/in/secret.txt"); pg.select_option("#sign-key",index=0); pg.fill("#sign-pass","Sig-pass-123!")
    pg.click("#sign-form button[type=submit]"); pg.wait_for_timeout(2000)
    sl=pg.locator("#sign-result a").first
    ok("sign + signature link", sl.count()>0, pg.inner_text("#sign-result")[:80])
    sig=pg.request.get(BASE.rstrip("/")+sl.get_attribute("href")).body(); open("/tmp/svdemo5/sig.sig","wb").write(sig)
    pg.set_input_files("#verify-file","/tmp/svdemo5/in/secret.txt"); pg.set_input_files("#verify-sig","/tmp/svdemo5/sig.sig"); pg.select_option("#verify-key",index=0)
    pg.click("#verify-form button[type=submit]"); pg.wait_for_timeout(1500)
    vt=pg.inner_text("#verify-result"); print("  verify ok:",vt[:80])
    ok("verify valid", pg.locator("#verify-result .ok, #verify-result.ok").count()>0)
    open("/tmp/svdemo5/in/tampered.txt","w").write("Tampered content")
    pg.set_input_files("#verify-file","/tmp/svdemo5/in/tampered.txt"); pg.click("#verify-form button[type=submit]"); pg.wait_for_timeout(1500)
    print("  verify tampered:",pg.inner_text("#verify-result")[:80]); ok("verify tampered rejected", pg.locator("#verify-result .err, #verify-result.err, #verify-result .bad").count()>0)
    # ciphers
    pg.click("button[data-view=ciphers]")
    pg.select_option("#cipher-kind","caesar"); pg.select_option("#cipher-action","encrypt"); pg.fill("#cipher-shift","3"); pg.fill("#cipher-text","HELLO WORLD")
    pg.click("#cipher-form button[type=submit]"); pg.wait_for_timeout(1000); ok("caesar encrypt", "KHOOR ZRUOG" in pg.inner_text("#cipher-result"), pg.inner_text("#cipher-result")[:60])
    pg.select_option("#cipher-action","decrypt"); pg.fill("#cipher-text","KHOOR ZRUOG"); pg.click("#cipher-form button[type=submit]"); pg.wait_for_timeout(1000)
    ok("caesar decrypt", "HELLO WORLD" in pg.inner_text("#cipher-result"))
    pg.select_option("#cipher-action","break")
    pg.fill("#cipher-text","WKH TXLFN EURZQ IRA MXPSV RYHU WKH ODCB GRJ DQG UXQV DZDB IURP WKH IDUPHU ZKR LV YHUB DQJUB DERXW LW"); pg.click("#cipher-form button[type=submit]"); pg.wait_for_timeout(1200)
    ok("caesar break", "QUICK BROWN FOX" in pg.inner_text("#cipher-result").upper(), pg.inner_text("#cipher-result")[:80])
    pg.select_option("#cipher-kind","vigenere"); pg.select_option("#cipher-action","encrypt"); pg.fill("#cipher-key","KEY"); pg.fill("#cipher-text","HELLO")
    pg.click("#cipher-form button[type=submit]"); pg.wait_for_timeout(1000); ok("vigenere encrypt", "RIJVS" in pg.inner_text("#cipher-result"), pg.inner_text("#cipher-result")[:60])
    pg.select_option("#cipher-action","decrypt"); pg.fill("#cipher-text","RIJVS"); pg.click("#cipher-form button[type=submit]"); pg.wait_for_timeout(1000); ok("vigenere decrypt","HELLO" in pg.inner_text("#cipher-result"))
    # password
    pg.click("button[data-view=password]")
    pg.fill("#pw-input","123456"); pg.click("#pw-form button[type=submit]"); pg.wait_for_timeout(1000); weak=pg.inner_text("#pw-result")
    pg.fill("#pw-input","correct-Horse-battery-Staple-77!"); pg.click("#pw-form button[type=submit]"); pg.wait_for_timeout(1000); strong=pg.inner_text("#pw-result")
    ok("password lab differentiates", weak!=strong and len(weak)>0, weak[:40].replace("\n"," ")+" || "+strong[:40].replace("\n"," "))
    # sensitive
    pg.click("button[data-view=sensitive]")
    pg.fill("#sens-text","my card 4111 1111 1111 1111 and email a@b.com password=hunter2"); pg.click("#sens-text-form button[type=submit]"); pg.wait_for_timeout(1200)
    print("  sens:",pg.inner_text("#view-sensitive")[-250:].replace("\n"," | "))
    ok("sensitive text scan has findings", len(pg.inner_text("#view-sensitive .result").strip())>0 if pg.locator("#view-sensitive .result").count() else False)
    pg.set_input_files("#sens-file","/tmp/svdemo5/in/secret.txt"); pg.click("#sens-file-form button[type=submit]"); pg.wait_for_timeout(1200)
    # dashboard
    pg.click("button[data-view=dashboard]"); pg.wait_for_timeout(1000)
    print("  dashboard:",pg.inner_text("#view-dashboard")[:300].replace("\n"," | "))
    # AI
    pg.click("button[data-view=ai]"); pg.click("#ai-simulate"); pg.wait_for_timeout(2500)
    ok("ai alerts + feedback buttons", pg.locator("button.fb").count()>=2)
    import os; ok("model persisted", os.path.exists("/tmp/svdemo5/data/models/isolation_forest.joblib"))
    m1=os.path.getmtime("/tmp/svdemo5/data/models/isolation_forest.joblib"); pg.click("#ai-refresh"); pg.wait_for_timeout(1500)
    ok("refresh reuses model", os.path.getmtime("/tmp/svdemo5/data/models/isolation_forest.joblib")==m1)
    pg.locator("button.fb[data-l=attack]").first.click(); pg.wait_for_timeout(1500); ok("feedback attack confirmed", "هجوم مؤكد" in pg.inner_text("#ai-anomalies"))
    # strex
    pg.click("button[data-view=strex]"); pg.fill("#strex-model-input","openai/gpt-5"); pg.fill("#strex-key-input","sk-fake-e2e-0000")
    pg.click("#strex-settings-form button[type=submit]"); pg.wait_for_timeout(1500)
    ok("strex settings saved, key masked", "sk-fake-e2e-0000" not in pg.content() and pg.locator("#strex-status .yes").count()>=2)
    pg.click("#strex-key-clear"); pg.wait_for_timeout(1200); ok("strex key cleared", pg.locator("#strex-key-clear").is_disabled())
    ok("start scan disabled w/o STREX", pg.locator("#scan-form button[type=submit]").is_disabled())
    # settings view toggles + language
    pg.click("button[data-view=settings]"); pg.click("#contrast-toggle"); pg.click("#font-toggle"); pg.wait_for_timeout(300)
    ok("contrast+font toggles", "high-contrast" in pg.get_attribute("body","class") and "large-text" in pg.get_attribute("body","class"))
    pg.click("#contrast-toggle"); pg.click("#font-toggle")
    pg.click("#lang-toggle"); pg.wait_for_timeout(500); ok("language toggle to EN", pg.get_attribute("html","lang")=="en" or "Dashboard" in pg.inner_text("nav") or "Encrypt" in pg.inner_text("nav"), pg.inner_text("nav")[:40].replace("\n"," "))
    pg.click("button[data-view=ai]"); pg.wait_for_timeout(800); pg.screenshot(path="/downloads/e2e-ai-en.png")
    print("JS errors:",errs); ok("no JS errors", not errs)
    b.close()
print("TOTAL pass",sum(res.values()),"of",len(res)); print("FAILED:",[k for k,v in res.items() if not v])
