# IoT Device Authentication & Network Security

Backend: Flask + SQLite | Frontend: HTML/JS dashboard | Mobile: Capacitor (APK) | Simulator: Python

## 1. Run backend
    cd backend
    pip install -r requirements.txt
    set ADMIN_KEY=myStrongKey        (Windows)   |   export ADMIN_KEY=myStrongKey   (Linux/Mac)
    python app.py
The API runs on http://localhost:5000. Open frontend/index.html in a browser,
enter the server URL (http://localhost:5000) and your admin key.

## 2. Register a device
Use the dashboard -> Register device -> copy Device ID and Secret.

## 3. Run simulator
    cd simulator
    pip install -r requirements.txt
    python device_sim.py http://localhost:5000 DEVICE_ID SECRET
Attack demo: use a wrong secret. After 5 failures the device is locked and alerts appear.

## 4. Build the APK
Requires Node.js and Android Studio.
    npm install
    npx cap add android
    npx cap sync
    npx cap open android      -> Build > Build APK(s)
In the app, enter your PC's LAN IP, e.g. http://192.168.1.10:5000 (phone and PC on same Wi-Fi).
For production: host the backend over HTTPS and set "cleartext" to false in capacitor.config.json.

## Security notes
- Device secrets are stored in plain text for the demo; use a KDF/HSM in production.
- Set SERVER_SECRET and ADMIN_KEY as environment variables; never hardcode them.
