import csv, os, tempfile
import pyotp
import app as lab
from werkzeug.security import generate_password_hash

FIELDS=['experiment','condition','trial','observed','expected','pass']
rows=[]
#pomocna funkcia na zapisanie vysledku testov do zoznamu
def record(exp,condition,trial,observed,expected):
    rows.append(dict(experiment=exp, condition=condition, trial=trial, observed=observed,
                     expected=expected, **{'pass':str(observed==expected).lower()}))
#pomocna funkcia na vynulovanie pocitadla posledneho pouziteho totp kodu v databaze
def reset_counter():
    with lab.conn() as c: c.execute('UPDATE account SET last_counter=-1 WHERE id=1')

def main():
    os.makedirs('results',exist_ok=True)
    with tempfile.TemporaryDirectory() as d:
        #docasna databaza = inicializacia tabuliek a vygenerovanie tajneho kluca
        lab.DB=os.path.join(d,'test.sqlite3'); lab.init_db(); secret=pyotp.random_base32()
        #do databazi vlozim test. ucet s hashovanym heslom cez pbkdf2
        with lab.conn() as c: c.execute('INSERT INTO account(id,username,password_hash,secret) VALUES(1,?,?,?)',
                            ('test',generate_password_hash('test-only-password', method='pbkdf2:sha256'),secret))
        #nastavim pevny casovy bod
        t=1_800_000_000
        totp=pyotp.TOTP(secret)

        #test1- clock drift ... rozne dlzky okna a casove odchylky
        for window in (0,1,2):
            for delta in (-3,-2,-1,0,1,2,3):
                for trial in range(1,4):
                    reset_counter(); token=totp.at(t+30*delta)
                    ok=lab.verify_totp(secret,token,now=t,window=window,replay=True)
                    record('clock drift',f'window={window}; offset={delta} steps',trial,'accept' if ok else 'reject','accept' if abs(delta)<=window else 'reject')
        #test2- replay attack
        for protection in (False,True):
            reset_counter(); token=totp.at(t)
            for trial in (1,2):
                ok=lab.verify_totp(secret,token,now=t,window=0,replay=protection)
                record('replay',f'counter tracking={protection}',trial,'accept' if ok else 'reject',
                       'reject' if protection and trial==2 else 'accept')
        reset_counter()
        #test3- zamietnutia neplatnych formatov TOTP kodu (neciselne a prilis kratke)
        record('malformed','non-numeric',1,'accept' if lab.verify_totp(secret,'abc123',now=t) else 'reject','reject')
        record('malformed','short code',1,'accept' if lab.verify_totp(secret,'123',now=t) else 'reject','reject')
        
        #test4- bezpecnostne prvky: https a cookie hlavicky
        for secure in (False,True):
            lab.app.config.update(TESTING=True,SESSION_COOKIE_SECURE=secure)
            c=lab.app.test_client(); r=c.post('/api/password',json={'username':'test','password':'test-only-password'})
            h=r.headers.get('Set-Cookie','')
            for flag,found in [('HttpOnly','HttpOnly' in h),('SameSite=Lax','SameSite=Lax' in h),('Secure','; Secure' in h)]:
                record('cookie header',f'SECURE={secure}; {flag}',1,'present' if found else 'absent',
                       'present' if flag!='Secure' or secure else 'absent')
    #namerane vysledky zapisem do csv
    with open('results/measurements.csv','w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(rows)

    failed=sum(r['pass']=='false' for r in rows)#spocitam neuspesne texty
    print(f'{len(rows)} observations, {failed} unexpected; saved results/measurements.csv')
    if failed: #ak nejaky test nepresiel 
        raise SystemExit(1)

if __name__=='__main__': 
    main()
