"""Simulated IoT device.
  python device_sim.py SERVER_URL DEVICE_ID SECRET            -> normal device
  python device_sim.py SERVER_URL DEVICE_ID wrongsecret       -> attacker (watch alerts + lockout)"""
import hashlib, hmac, random, sys, time, requests

server, did, secret = sys.argv[1].rstrip("/") + "/api", sys.argv[2], sys.argv[3]

def authenticate():
    r = requests.post(server + "/auth/challenge", json={"device_id": did})
    if r.status_code != 200:
        return None, r.json().get("error")
    nonce = r.json()["nonce"]
    resp = hmac.new(secret.encode(), ("%s|%s" % (nonce, did)).encode(), hashlib.sha256).hexdigest()
    v = requests.post(server + "/auth/verify", json={"device_id": did, "nonce": nonce, "response": resp})
    return (v.json().get("token"), None) if v.status_code == 200 else (None, v.json().get("error"))

token, err = authenticate()
while not token:
    print("Failed:", err)
    time.sleep(2)
    token, err = authenticate()
print("Authenticated")
while True:
    data = {"temperature": round(random.uniform(20, 30), 1), "humidity": random.randint(30, 60)}
    r = requests.post(server + "/telemetry", json=data, headers={"Authorization": "Bearer " + token})
    print(r.status_code, data)
    if r.status_code == 401:
        token, _ = authenticate()
    time.sleep(5)
