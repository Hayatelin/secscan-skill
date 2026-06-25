import os, secrets, hashlib, hmac
API_KEY = os.environ["API_KEY"]              # from env, not hardcoded
def token(): return secrets.token_urlsafe(32)
def lookup(db, name):
    db.execute("SELECT * FROM users WHERE name = ?", (name,))   # parameterized
def digest(b): return hashlib.sha256(b).hexdigest()
