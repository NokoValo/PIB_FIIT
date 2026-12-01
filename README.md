# PIB: TOTP & Passkeys – praktická časť

Lokálny experimentálny projekt k zadaniu Juraja Vala. Zahŕňa spustiteľnú Flask aplikáciu, automatizované pokusy, plán, zdroje dvoch LaTeX dokumentov a testy. **Nie je určený na produkciu ani na vystavenie do siete.**

## Čo ideš odprezentovať (15 minút)

1. Architektúra a metodika (2–3 min): jeden prehliadač, Flask na localhost, PyOTP, py_webauthn, lokálne SQLite, mobilný authenticator a DevTools. Vysvetli registráciu TOTP a passkey i to, čo sa ukladá na serveri.
2. TOTP (4 min): spáruj testovací účet cez QR, prihlás sa heslom + TOTP; otestuj replay, toleranciu posunu a neplatný vstup. Zaznamenaj tabuľku a snímky bez tajomstiev.
3. Passkey (4 min): registrácia, odhlásenie, prihlásenie passkey. Potom otestuj zamietnutie nesprávne očakávaného originu serverom aj neplatného RP ID prehliadačom. Ide o dva *syntetické negatívne testy*, nie reálny phishingový web.
4. Cookies a limity (2 min): pozri HttpOnly, SameSite a Secure, vysvetli lokálny HTTP vs. HTTPS. Uveď riziko znovupoužitia odcudzeného podpísaného cookie aj po odhlásení v tejto vzorke.
5. Záver a dokončenie (2 min): zhrň pozorované výsledky, obmedzenia, kroky pre final report. **Doplň skutočné výsledky, nie očakávania.**

## 1. Inštalácia a spustenie

Python 3.10+ (odporúčaný 3.11–3.13), Chrome/Chromium, aplikácia na TOTP v mobile. V termináli rozbaľ ZIP, prejdi do priečinka, v ktorom je `app.py`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```
Windows PowerShell: `py -m venv .venv`, `.\.venv\Scripts\Activate.ps1`, potom `python -m pip install -r requirements.txt` a `python app.py`. Ak systém blokuje aktiváciu, použi priamo `.\.venv\Scripts\python.exe` namiesto `python`.

Otvor **http://localhost:5000** (nie `127.0.0.1`; WebAuthn origin a RP ID sú zámerne presné). Server musí zostať spustený. Na počítači zvoľ svoje testovacie meno a nové náhodné testovacie heslo (min. 10 znakov), klikni Create account, potom Password step. Po reštarte sa session zneplatnia, ale SQLite účet a passkeys zostávajú. Reset: zastav server a vymaž `lab.sqlite3`; tým zničíš lokálne testovacie dáta. Ak v Chrome zostanú staré passkeys, odstráň ich v správcovi hesiel alebo použi nový profil. Ak je port obsadený, zastav iný proces alebo nastav LAB_PORT, napr. `LAB_PORT=5001 python app.py`; URL sa zmení na `http://localhost:5001` a presný origin sa zohľadní. URL v negatívnom teste je zámerne iná.

## 2. Postup TOTP

1. Po Password step klikni Show enrollment QR, naskenuj ho testovacím profilom v autentifikátore a vlož aktuálny šesťmiestny kód. Následne stlač Verify TOTP. Stav over cez Status. Používaj správny čas na mobile aj počítači.
2. Replay v reálnej appke: po prvom prijatí sa odhlás, vykonaj opäť Password step a **v tom istom 30-sekundovom intervale** pošli rovnaký kód. Očakávaj odmietnutie. Pre nový pokus musíš počkať na nový interval. Ak interval prejde počas pokusu, urob ho znova.
3. Neplatný vstup: po Password step pošli napr. `abc123`; očakávaj odmietnutie. Po úspešnom prihlásení je potrebné znovu kliknúť Password step, aby sa testovala prihlasovacia vetva.
4. Spusti `python experiments.py`. Výstup je `results/measurements.csv`. Zaznamenáva window 0, 1, 2, posuny -3 až +3 intervaly, 3 opakovania, kontrolné replay páry, neplatný vstup a hlavičky cookies. Skript používa **fixný simulovaný serverový čas** na hranici intervalu, náhodný testovací secret a dočasnú DB. Neposúva systémový čas a neoveruje skutočné driftovanie zariadenia. Posun o jeden interval = 30 s; používateľ môže reálne vidieť rôzny zvyšný čas platnosti v závislosti od hranice intervalu.
5. Replay baseline (`counter tracking=False`) zámerne demonštruje čisto validačnú kontrolu bez ochrany. Produkčná cesta aplikácie má `replay=True`. Po prijatí budúceho intervalu je starší interval odmietnutý aj keď je ešte vo window. Nízka pravdepodobnosť kolízie 6-miestnych kódov medzi intervalmi môže vyvolať neočakávaný výsledok – zaznamenaj a experiment zopakuj.

QR, URI, secret, heslá a platné kódy sú citlivé. **Nikdy ich neuvádzaj v screenschotoch ani v repozitári**; po pokuse profil v autentifikátore zmaž.

## 3. Passkeys – dva rozdielne negatívne pokusy

1. Po Password step klikni Register passkey, potvrď prompt prehliadača, odhlás sa a stlač Passkey login. Skontroluj Status. Potrebný je kompatibilný autentifikátor podporujúci user verification; nie každý virtuálny/softvérový autentifikátor predstavuje reálnu biometriu. Pri problémoch použi Chrome DevTools > More tools > WebAuthn, Enable virtual authenticator, CTAP2, internal, resident key a user verification. Tento nástroj simuluje autentifikátor; nepreukazuje vlastnosti fyzického zariadenia.
2. **Nesprávny origin na serveri:** po odhlásení stlač Try wrong expected origin a potvrď autentifikátor. Prehliadač vytvorí platnú odpoveď pre localhost, ale server zámerne očakáva iný origin a musí ju odmietnuť. Je to test serverovej kontroly, nie kontakt s útočníckou doménou. Odfotografuj chybovú hlášku bez credential ID alebo podpisu.
3. **Neplatný RP ID v prehliadači:** klikni Try invalid RP ID. JavaScript zámerne žiada `example.invalid` zo stránky localhost. Prehliadač by mal zamietnuť operáciu (`SecurityError`); konkrétne znenie sa môže líšiť. Je to test politiky RP ID, nie úplná demonštrácia skutočnej phishing stránky.
4. DevTools > Network: pozri request `/api/passkey/login/verify`, `response.clientDataJSON` (base64url). Na bezpečné zobrazenie originu v konzole vlož hodnotu z testovacej požiadavky:

```javascript
// Nahraď hodnotu; údaje zostávajú iba v lokálnej konzole.
const s = 'SEM_VLOZ_clientDataJSON';
const b = s.replace(/-/g, '+').replace(/_/g, '/');
JSON.parse(atob(b + '='.repeat((4-b.length%4)%4)));
```

Zobrazí typ, challenge a origin; odhaľ len origin/typ, challenge a ostatné údaje v snímke začierni. WebAuthn preveruje RP ID hash, origin, challenge, podpis a pri tejto konfigurácii aj user verification. Origin zahŕňa schému, host a port; RP ID je host/domain bez portu a musí vyhovovať pravidlám prehliadača. Passkey nie je bežné heslo a jej označenie za MFA závisí od authenticatora a overenia používateľa.

## 4. Session a transport

Po prihlásení cez TOTP/passkey otvor DevTools > Network > príslušná odpoveď > Response Headers > Set-Cookie a Application > Cookies > localhost. Ulož tabuľku vlastností, **nikdy hodnotu cookie**. Na HTTP lab používa HttpOnly=true, SameSite=Lax, Secure=false, aby sa dalo jednoducho experimentovať. Výnimka secure context localhost pre WebAuthn neznamená šifrovaný HTTP prenos.

Na *samostatný* pokus s hlavičkou Secure ukonči server a spusti:

```bash
LAB_HTTPS=1 python app.py
# v druhom termináli:
curl -k -i -X POST https://localhost:5000/api/password -H 'Content-Type: application/json' -d '{"username":"juraj","password":"TVOJE_TESTOVACIE_HESLO"}'
```

Uprav testovacie údaje. Na Windows PowerShell použi `curl.exe` a vhodne escapuj JSON alebo vykonaj pokus cez testy. `-k` obchádza overenie samopodpísaného certifikátu, preto je iba pre lokálny lab a nevypovedá o bezpečnej produkčnej TLS konfigurácii; výstup obsahuje živé cookie – nezdieľaj ho. Pre passkey použi pôvodný HTTP localhost: s nedôveryhodným certifikátom môže prehliadač WebAuthn odmietnuť. 

HttpOnly bráni čítaniu cookie cez JavaScript, nie vykonávaniu akcií XSS skriptom. SameSite=Lax zmierňuje určité CSRF scenáre, nie všetky. Secure vyžaduje HTTPS pre prenos cookie; nebráni krádeži cookie inými cestami. Flask tu používa podpísané, ale nešifrované client-side session cookies; test `test_signed_cookie_can_be_replayed_after_logout` demonštruje, že kópia vydaného platného cookie zostáva akceptovaná po logout až do expirácie alebo zmeny kľúča. Produkcia potrebuje napr. server-side session ID, rotáciu a revokáciu a CSRF ochranu.

## 5. Testy a merania

```bash
python experiments.py
python -m pytest -q
python tests/browser_smoke.py
```
Posledný test vyžaduje Playwright a lokálny Chromium v PATH, na Windows prípadne premennú `CHROMIUM_PATH` s úplnou cestou ku Chrome/Chromium. Používa lokálny headless browser a **virtuálny** autentifikátor. Test vyžaduje voľný port 5000; najskôr zastav ručne spustenú aplikáciu. Týmto testom sa nevykonáva biometria ani test reálneho mobilu. Vytvor si vlastné merania a vyplň tabuľky v `presentation.tex` a `documentation_content.tex`. Súbor `results/measurements.csv` v balíku vznikol pri technickom overení asistenta, nie na tvojom počítači – prepíš ho vlastným behom.

Tabuľka do záznamu: dátum/čas a OS; verzia Python/Flask/PyOTP/py_webauthn/Chrome; test, nastavenia, očakávaný a pozorovaný výstup, počet opakovaní, výsledok a screenshot ID. Odporúčané screenshoty: S1 architektúra (prekresli), S2 TOTP výsledky bez QR/kódu, S3 výpis CSV, S4 passkey registration/login bez údajov, S5 origin mismatch, S6 RP ID SecurityError, S7 cookie flags bez hodnoty. Každý screenshot stručne opíš a označ dátumom.

## 6. Bezpečnosť a obmedzenia

Lab povoľuje len jeden účet, nemá rate limiting, CSRF ochranu, kompletnú obnovu účtu, ochranu proti enumerácii, validované production TLS, ani bezpečnú správu tajomstiev; TOTP secret je v SQLite v otvorenom tvare. Zahŕňa registráciu passkey už po hesle ako zjednodušenie, nie produkčný onboarding. Ukladaj DB len lokálne, nedávaj ju do gitu. Debug je vypnutý a server počúva iba na 127.0.0.1. Nedokazuje ochranu proti XSS ani celkovú odolnosť proti phishingu. Testy neútočia na cudzie systémy. Sign counter sa môže pri synchronizovaných passkeys správať odlišne; neinterpretuj ho ako univerzálny dôkaz klonovania.

Aplikácia používa **py_webauthn** pre serverovú Python implementáciu a natívne WebAuthn API pre browser, nie pôvodne plánovaný SimpleWebAuthn: táto výmena udrží Flask stack jednoduchý. SimpleWebAuthn je alternatíva najmä pre JS/TS. Túto zmenu vysvetli na prezentácii.

## 7. LaTeX súbory

- `presentation.tex`: 4:3 Beamer Madrid, modrá, rovnaký vizuálny štýl a hlavička/päta ako v 1. prezentácii. Nahraď políčka `TODO` vlastnými meraniami a dátumom. PDF zostaví `pdflatex presentation.tex` (2×). Zadanie spomína **PowerPoint**: Beamer vytvorí PDF, nie editovateľné `.pptx`. Over si u vyučujúceho, či PDF akceptuje; inak obsah prenes do PowerPointu a ulož aj `.pptx`.
- `documentation_content.tex`: samostatný obsah na vloženie do existujúceho LaTeX projektu pomocou `\input{documentation_content}` pred bibliografiou. `documentation_standalone.tex` umožní jeho samostatný náhľad cez `pdflatex documentation_standalone.tex` (2×). Potrebné balíky sú uvedené v hlavičke súboru. Priložená existujúca dokumentácia bola PDF, nie zdroj `.tex`, takže automatické presné nadviazanie na jej preambulu/bibliografiu nemožno zaručiť. Ak máš `.tex` / Overleaf projekt, doplň ho pre presné zlúčenie a štýl.

## Zdroje

- RFC 6238: https://www.rfc-editor.org/rfc/rfc6238
- PyOTP: https://pyauth.github.io/pyotp/
- W3C WebAuthn: https://www.w3.org/TR/webauthn-3/
- Python WebAuthn registration: https://duo-labs.github.io/py_webauthn/registration.html
- Python WebAuthn authentication: https://duo-labs.github.io/py_webauthn/authentication.html
- Chromium supported origins: https://chromium.googlesource.com/chromium/src/+/main/content/browser/webauth/origins.md
- Flask session security: https://flask.palletsprojects.com/en/stable/web-security/
# PIB_FIIT
