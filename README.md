# SimpleWebShare

Self‑hosted Download-/Upload‑Bereich ohne Datenbank.  
**Resumable Uploads**, minimalistische Nutzerverwaltung (JSON), Admin‑UI.

## Features
- Passwort-Login (users.json), Rollen: admin/user, optionales Ablaufdatum
- Bereiche pro Kunde via **Scope** (`/share/files/<scope>`)
- **Großer Upload (Chunks)** mit Resume, Speed, ETA
- Standard‑Upload mit Fortschritt & Abbrechen
- Download einzelner Dateien (robuster Stream)
- **ZIP‑Download** eines Scopes (bis ca. 2 GB)
- **Download‑Counter** (Log‑basiert)
- Systemcheck (Rechte, Limits, chunk.php‑Probe)
- „all“ (global) als Upload‑Ziel **deaktiviert**

## Voraussetzungen
- PHP ≥ 7.4 (empfohlen ≥ 8.0), Zip‑Extension
- Schreibrechte auf `/share/files`, `/share/.chunks`, `/share/logs`

## Installation
1. Ordner **share/** auf den Server laden (z. B. `https://example.com/share/`).
2. In `share/`:
   - `.htaccess` mit `RewriteEngine Off`
   - Optional: `.user.ini` aus `.user.ini.example` kopieren und Limits anpassen
3. **Initialen Admin anlegen**:
   - `share/scripts/pwgen.php.example` → als `pwgen.php` speichern
   - im Browser aufrufen: `https://example.com/share/scripts/pwgen.php`
   - erzeugtes Passwort notieren
   - **`pwgen.php` direkt löschen!**
4. Login: `https://example.com/share/` → **admin** / generiertes Passwort
5. Unter „Nutzerkonten“ Kunden anlegen (Passwort setzen), Dateien hochladen.

## Sicherheit
- CSRF‑Tokens, Pfad‑Sanitizing, Dotfiles verborgen
- Keine Uploads nach `all` (global)
- Nach Nutzung `pwgen.php` löschen
- **`users.json` nie committen** (ist in `.gitignore`)

## Upload‑Limits
Falls große Uploads abbrechen, in `/share/.user.ini` z. B.:
