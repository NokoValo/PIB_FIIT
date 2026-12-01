"""LOCAL LAB ONLY: intentionally incomplete controls; see README.md."""
import base64, io, json, os, secrets, sqlite3, time
from datetime import timedelta
import pyotp, qrcode
from flask import Flask, jsonify, render_template, request, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from webauthn import (generate_registration_options, verify_registration_response,
                      generate_authentication_options, verify_authentication_response, options_to_json)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, ResidentKeyRequirement,
    UserVerificationRequirement, PublicKeyCredentialDescriptor)

###KONFIGURACIA###
app = Flask(__name__)#instancia webapp
app.secret_key = secrets.token_bytes(32)  #resetujem vsetky sesony pri restarte
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                  SESSION_COOKIE_SECURE=os.getenv('LAB_HTTPS') == '1',
                  PERMANENT_SESSION_LIFETIME=timedelta(minutes=20))#cas relacie 
DB = os.getenv('LAB_DB', 'lab.sqlite3')
PORT = int(os.getenv('LAB_PORT', '5000'))
# identifikator strany pre webauthn protokol
RP_ID = 'localhost'
#url podla toho ci mam zapnute https
ORIGIN = ('https' if os.getenv('LAB_HTTPS') == '1' else 'http') + f'://localhost:{PORT}'
#slovnik na ukladanie kratkodobych jednorazovych vyziev
challenges = {}

def conn(): #pomocna funkcia na pripojenie tabuliek k SQLite DB
    c = sqlite3.connect(DB, timeout=5)
    c.row_factory = sqlite3.Row
    return c

def init_db():#inicializacia databazy
    if os.path.exists(DB):#pri opatovnom spusteny vymazem subor s DB
        try:
            os.remove(DB)
        except OSError as e:
            print(f"Nepodarilo sa vymazat staru databazu: {e}")    
    
    with conn() as c:
        #vytvorim dve databazy pomocou sql skriptu
        c.executescript('''CREATE TABLE IF NOT EXISTS account (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL, secret TEXT NOT NULL, 
                        enrolled INTEGER NOT NULL DEFAULT 0, last_counter INTEGER NOT NULL DEFAULT -1);
                        CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, public_key BLOB NOT NULL, 
                        sign_count INTEGER NOT NULL);''')

def account():
    with conn() as c:
        return c.execute('SELECT * FROM account WHERE id=1').fetchone()#vrati primarny ucet

def error(msg, code=400): return jsonify(ok=False, error=msg), code

def password_ok(): return session.get('password_ok') is True

#kontrola ci je pouzivatel plne autentifikovany v session
def auth_ok(): return session.get('authenticated') is True

#challenge = vyzva od serveru pre moj pc (vyzva je jednorazova)
#moj pc vyzvu prijme, podpise ju mojim heslom/passkey/... a posle ju naspat serveru

def save_challenge(kind, value):
    now = time.time()
    for k, item in list(challenges.items()): #prejdem slovnik challanges a vymazem vyzvy ktorym vyprsal timeout
        if item['expires'] < now: challenges.pop(k, None)
    #vygenerovanie a ulozenie novej vyzvy
    token = secrets.token_urlsafe(24)#token = kluc pre danu vyzvu
    challenges[token] = {'kind': kind, 'value': value, 'expires': now + 120}
    session['challenge_token'] = token

def take_challenge(kind): #zabezpecuje jednorazovost tokenu 
    token = session.pop('challenge_token', None) #vyberiem a vymazem zo slovniku
    item = challenges.pop(token, None) if token else None
    if not item or item['kind'] != kind or item['expires'] < time.time():#overenie platnosti a spravnosti vyzvy
        raise ValueError('Missing, expired, or already consumed challenge') #ak nieco nesedi osetril som chybu
    return item['value'] #vratim hodnotu vyzvy

def verify_totp(secret, code, now=None, window=1, replay=True): #Zabezpecuje ochranu pred replay atacks a clock drift
    #kontrola formatu TOTP
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit(): 
        return False
    now = time.time() if now is None else now
    counter = int(now // 30)#vypocitam aktualny 30s casovy interval
    totp = pyotp.TOTP(secret)
    matches = [counter + d for d in range(-window, window+1)
               if counter + d >= 0 and secrets.compare_digest(totp.at((counter+d)*30), code)]
    if not matches: return False
    with conn() as c: #zapis do DB
        #strictly increasing counters (a future accepted token makes older ones invalid)
        accepted = max(matches)
        if replay:
            cur = c.execute('UPDATE account SET last_counter=? WHERE id=1 AND last_counter<?', (accepted, accepted))
            return cur.rowcount == 1 
        return True

### FUNGOVANIE STRANKY ### reprezentacia web servera
@app.get('/')
def index(): #vykreslenie stranky podla 
    return render_template('index.html', origin=ORIGIN, secure=app.config['SESSION_COOKIE_SECURE'])

@app.post('/api/setup')
def setup():#setup account
    data = request.get_json(silent=True) or {}
    name, password = str(data.get('username','')).strip(), str(data.get('password',''))
    if not name or len(password) < 10: return error('Username required; password must contain at least 10 characters.') #heso musi mat aspon 10 znakov
    try:
        with conn() as c: c.execute('INSERT INTO account(id, username, password_hash, secret) VALUES (1,?,?,?)', #ulozi do databazy
                           (name, generate_password_hash(password, method='pbkdf2:sha256'), pyotp.random_base32())) #heslo hashujem podla pbkdf2:sha256 ... secret key sa vytvori podla pyotp.random_base32() 
    except sqlite3.IntegrityError: return error('Lab account already exists. See README to reset.') #ak uz ucet existuje
    return jsonify(ok=True)

@app.post('/api/password')
def password(): #log in with password
    data = request.get_json(silent=True) or {}; row = account()
    if not row or row['username'] != data.get('username') or not check_password_hash(row['password_hash'], str(data.get('password',''))): #skontrolujem ci uz mam ulozeny takyto ucet
        return error('Invalid credentials', 401)
    session.clear(); session['password_ok'] = True; session.permanent = True #ak nenastane chyba vycistim staru session
    return jsonify(ok=True, totp_enrolled=bool(row['enrolled'])) #vratim info ci uz mam nastaveny TOTP

@app.get('/api/qr')
def qr(): #generovanie QR codu
    if not password_ok(): return error('Password login required', 401)
    row = account()
    if row['enrolled']: return error('TOTP already enrolled. Reset lab to enroll again.')
    uri = pyotp.TOTP(row['secret']).provisioning_uri(name=row['username'], issuer_name='PIB local lab')
    #vygenerujem obrazok qr kodu pomocou kniznice qrcode
    img=qrcode.make(uri); buf=io.BytesIO(); img.save(buf, format='PNG'); buf.seek(0)
    #odoslem obrazok do prehliadaaca a zakazem jeho ukladanie do cache
    response=send_file(buf, mimetype='image/png'); response.headers['Cache-Control']='no-store'; return response

@app.post('/api/totp')
def totp(): #kontrola TOTP
    if not password_ok(): return error('Password login required', 401)
    row=account(); data=request.get_json(silent=True) or {}
    if not verify_totp(row['secret'], data.get('code', ''), window=1): 
        return error('Invalid or already used code', 401)
    with conn() as c: c.execute('UPDATE account SET enrolled=1 WHERE id=1') #zapisanie nastavenia 2FA DB
    session.clear(); session['authenticated']=True; session['method']='password + TOTP'; session.permanent=True #vycistenie sesion
    return jsonify(ok=True)

@app.post('/api/passkey/register/options')
def reg_options(): #vygenerovanie moznosti registracie Passkeys
    if not (password_ok() or auth_ok()): #kontrola prihlasenia
        return error('Password or full login required', 401)
    row=account()
    #nacitam existujuce pripojenia credentials z databazy
    with conn() as c: creds=c.execute('SELECT id FROM credentials').fetchall()
    #vygenerujem webauthn registracne moznosti pre server a pouzivatela
    opts=generate_registration_options(rp_id=RP_ID, rp_name='PIB local lab', user_id=b'local-user-1', user_name=row['username'],
        authenticator_selection=AuthenticatorSelectionCriteria(resident_key=ResidentKeyRequirement.PREFERRED,
        user_verification=UserVerificationRequirement.REQUIRED),
        exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(x['id'])) for x in creds])
    save_challenge('register', opts.challenge)
    #vrati vygenerovane moznosti do prehliadaca
    return app.response_class(options_to_json(opts), mimetype='application/json')

@app.post('/api/passkey/register/verify')
def reg_verify():#passkey registration
    if not (password_ok() or auth_ok()): 
        return error('Password or full login required', 401)
    try:
        challenge=take_challenge('register')
        v=verify_registration_response(credential=request.get_json(), expected_challenge=challenge,
             expected_rp_id=RP_ID, expected_origin=ORIGIN, require_user_verification=True)
        #zapisem do DB public key a counter podpisov
        with conn() as c: c.execute('INSERT INTO credentials(id, public_key, sign_count) VALUES (?,?,?)',
                                    (bytes_to_base64url(v.credential_id), v.credential_public_key, v.sign_count))
        #vrati 
        return jsonify(ok=True, message='Registration verified')
    except Exception as exc: 
        return error(f'Registration rejected: {exc}')

@app.post('/api/passkey/login/options')
def login_options(): #moznosti prihlasenia
    with conn() as c: creds=c.execute('SELECT id FROM credentials').fetchall() #vyberie vsetky moznosti z DB
    if not creds: 
        return error('Register a passkey first.')
    opts=generate_authentication_options(rp_id=RP_ID, allow_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(x['id'])) for x in creds],
                                        user_verification=UserVerificationRequirement.REQUIRED)
    save_challenge('login', opts.challenge)
    #vrati moznost prihlasenia
    return app.response_class(options_to_json(opts), mimetype='application/json')

@app.post('/api/passkey/login/verify')
def login_verify(): #overenie prihlasenia pomocou passkeys
    try:
        challenge=take_challenge('login'); cred=request.get_json()
        with conn() as c: row=c.execute('SELECT * FROM credentials WHERE id=?', (cred.get('id'),)).fetchone() #vyhlasa publick key v databaze pomocou ID
        if not row: 
            raise ValueError('Unknown credential')
        #umela kontrola pre demonstraciu serverovej kontroly phishingu
        expected = 'http://127.0.0.1:5000' if request.args.get('wrong_origin') == '1' else ORIGIN
        v=verify_authentication_response(credential=cred, expected_challenge=challenge, expected_rp_id=RP_ID,
            expected_origin=expected, credential_public_key=row['public_key'], credential_current_sign_count=row['sign_count'],
            require_user_verification=True)
        with conn() as c: c.execute('UPDATE credentials SET sign_count=? WHERE id=?', (v.new_sign_count,row['id'])) #aktualizujem DB (pocitadlo podpisov)
        session.clear(); session['authenticated']=True; session['method']='passkey'; session.permanent=True
        return jsonify(ok=True, message='Authentication verified', sign_count=v.new_sign_count)
    except Exception as exc: return error(f'Authentication rejected: {exc}')

@app.get('/api/status')
def status(): #kontrola stavu prihlasenia
    return jsonify(authenticated=auth_ok(), password_ok=password_ok(), method=session.get('method'), cookie_secure=app.config['SESSION_COOKIE_SECURE'])

@app.post('/api/logout')
def logout(): 
    session.clear(); return jsonify(ok=True) #vycistim celu relaciu

if __name__ == '__main__':
    init_db()
    print('LOCAL LAB ONLY — open', ORIGIN, flush=True)
    #spusti testovaci web server
    app.run(host='127.0.0.1', port=PORT, debug=False, ssl_context='adhoc' if os.getenv('LAB_HTTPS') == '1' else None)