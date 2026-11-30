# VOID Signaling + Web-Client (0.5.0)

Der Server liefert jetzt zusätzlich den Web-Client unter `/` aus (iPhone, Android, PC). Gleicher Port, gleiches Protokoll wie die Android-App.

## Start
Node.js 20+: `npm install && npm start` (Port 8080, per `PORT` änderbar).
Hinter einen HTTPS/WSS-Reverse-Proxy stellen. Browser erlauben WebRTC nur über HTTPS.

## iPhone
Safari: `https://DEIN-SERVER/` öffnen, Teilen, "Zum Home-Bildschirm".
