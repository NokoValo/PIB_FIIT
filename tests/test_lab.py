import os, tempfile, time
import pyotp, pytest
import app as lab

@pytest.fixture
def client(tmp_path):
    lab.DB=str(tmp_path/'test.sqlite3'); lab.init_db(); lab.app.config.update(TESTING=True,SESSION_COOKIE_SECURE=False)
    return lab.app.test_client()

def test_totp_replay_and_cookie(client):
    assert client.post('/api/setup',json={'username':'tester','password':'local-password'}).status_code==200
    r=client.post('/api/password',json={'username':'tester','password':'local-password'})
    h=r.headers['Set-Cookie']; assert 'HttpOnly' in h and 'SameSite=Lax' in h and '; Secure' not in h
    assert client.get('/api/qr').status_code==200
    code=pyotp.TOTP(lab.account()['secret']).now()
    assert client.post('/api/totp',json={'code':code}).status_code==200
    assert client.get('/api/status').json['authenticated']
    assert client.post('/api/password',json={'username':'tester','password':'local-password'}).status_code==200
    assert client.post('/api/totp',json={'code':code}).status_code==401
    assert client.get('/api/qr').status_code==400

def test_challenge_one_use(client):
    lab.save_challenge # verify using request context
    with lab.app.test_request_context('/'):
        lab.save_challenge('login', b'abc')
        assert lab.take_challenge('login')==b'abc'
        with pytest.raises(ValueError): lab.take_challenge('login')

def test_authorization(client):
    assert client.get('/api/qr').status_code==401
    assert client.post('/api/passkey/register/options',json={}).status_code==401
    assert client.post('/api/totp',json={'code':'123456'}).status_code==401

def test_signed_cookie_can_be_replayed_after_logout(client):
    client.post('/api/setup',json={'username':'tester','password':'local-password'})
    client.post('/api/password',json={'username':'tester','password':'local-password'})
    code=pyotp.TOTP(lab.account()['secret']).now()
    assert client.post('/api/totp',json={'code':code}).status_code==200
    cookie=client.get_cookie('session').value
    assert client.post('/api/logout',json={}).status_code==200
    assert client.get('/api/status').json['authenticated'] is False
    other=lab.app.test_client(); other.set_cookie('session',cookie)
    assert other.get('/api/status').json['authenticated'] is True
    # Demonstrates absence of server-side revocation, not an attack on Flask signatures.
