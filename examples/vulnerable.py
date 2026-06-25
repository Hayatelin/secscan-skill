# Intentionally insecure sample — used to demo secscan. DO NOT copy.
import os, hashlib, random, subprocess

API_KEY = "sk-1234567890abcdefghij1234"          # hardcoded secret
password = "hunter2supersecret"                    # hardcoded credential

def run(cmd):
    os.system("sh -c " + cmd)                      # os.system + concat
    subprocess.run(cmd, shell=True)                # shell=True

def lookup(db, name):
    db.execute(f"SELECT * FROM users WHERE name = '{name}'")   # SQL f-string

def tokenize(data):
    return eval(data)                              # eval()

def weak_id():
    return hashlib.md5(str(random.random()).encode()).hexdigest()  # weak hash + random
