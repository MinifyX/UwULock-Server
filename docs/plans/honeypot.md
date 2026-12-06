# Plan: Honeypot (Server 0.9.0-beta.1)

Entscheidungen von Lorin vom 06.12.2026, umgesetzt auf `feat/honeypot`. Der API-Vertrag steht in
[uwu-api.md §25](../uwu-api.md#25-honeypot), die Beschreibung für Admins (nach dem Bau) in
[honeypot.md](../honeypot.md).

## Ziel

Angreifer sollen sich verraten: mit geleakten Zugangsdaten zu Köder-Konten, mit Anmeldeversuchen
an Fallen-Adressen oder mit Kanarien, die Nutzer in ihre echten Tresore legen. Jeder Treffer wird
protokolliert, die Admins werden benachrichtigt, die Adresse wird für echte Konten gesperrt, und
der Kanarien-Besitzer bekommt einen Sicherheitshinweis.

## Die drei Fallen

| Art | Wer legt an | Was ist ein Treffer | Antwort an den Angreifer |
| --- | --- | --- | --- |
| **Köder-Konto** (`decoy`) | Admin | jede Passwort-Anmeldung an der Adresse (richtig oder falsch) | wie ein echtes Konto: mit dem Köder-Passwort echte Anmeldung in einen Schein-Tresor |
| **Fallen-Adresse** (`trap`) | Admin | jede Passwort-Anmeldung, egal mit welchem Passwort | genau wie ein unbekanntes Konto / falsches Passwort |
| **Kanarien-Link** (`canary`, Typ `link`) | jeder Nutzer | Öffnen von `/r/<token>`, Absenden des Formulars | eine unauffällige Anmeldeseite, nach dem Absenden „falsche Anmeldedaten“ |
| **Kanarien-Login** (`canary`, Typ `login`) | jeder Nutzer | jede Passwort-Anmeldung an der vom Server erzeugten Adresse | wie eine Fallen-Adresse |

## Datenmodell (Migration 0029, Haupt-Datenbank)

- `honeypot_decoys`: `id`, `email` (unique, normalisiert), `note` (Admin-Notiz), `seed` (JSON aus
  dem Browser, nur Chiffrat und KDF, siehe unten), `created`, `reset` (letztes Neuaufsetzen).
- `honeypot_traps`: `id`, `email` (unique), `note`, `owner` (Nutzer-ID bei Kanarien-Logins, sonst
  NULL), `canary` (ID des Kanarien bei Kanarien-Logins), `created`.
- `honeypot_canaries`: `id`, `user_id` (ON DELETE CASCADE), `type` (`link`|`login`),
  `token_hash` (SHA-256 des Link-Tokens; nur Typ `link`), `token` (der Link selbst, damit der
  Besitzer ihn wieder sieht; das ist kein Geheimnis gegenüber dem Server), `email` (nur `login`),
  `created`. Der Inhalt des Tresor-Eintrags kommt nie hierher.
- `honeypot_hits`: `id`, `time`, `kind` (`decoy`|`trap`|`canary`), `event`
  (`login`|`opened`|`submitted`), `target` (Köder-, Fallen- oder Kanarien-ID), `owner` (bei
  Kanarien), `ip`, `user_agent`, `client_name`, `client_version`, `device_name`, `device_type`,
  `username` (der eingegebene Benutzername; **nie** ein Passwort), `blocked` (Adresse gesperrt),
  `spared` (nicht gesperrt, weil der Besitzer sich von dort angemeldet hat). GeoIP wird wie bei
  den fehlgeschlagenen Anmeldungen beim Lesen ergänzt.
- `honeypot_actions`: `id`, `time`, `decoy`, `ip`, `method`, `route` (die Route, nicht die URL mit
  IDs), `status`, `user_agent`. Höchstens 10 000 je Köder, die ältesten fallen weg.
- Einstellungen unter dem Schlüssel `honeypot` in `server` (JSON): `blockIps` (true), `blockDays`
  (30), `canariesPerUser` (10), `canaryDomain` (null = Host der öffentlichen Adresse).
- Feature-Schalter `honeypot` in der Gruppe `sign-in`, **standardmäßig aus**, auch für Server,
  die vor 0.9 liefen.

## Sandbox (Köder-Konten)

- **Eigene Datenbank:** `<data>/honeypot/sandbox.db` mit denselben Migrationen, Dateien unter
  `<data>/honeypot/files`. Die Köder-Konten sind dort ganz normale `users`. In der
  Haupt-Datenbank gibt es sie nicht: Nutzerlisten, Statistik, Metriken, Backups, Einladungen,
  SSO/SCIM, Familien und Notfallzugriff sehen sie also gar nicht und können sie nicht
  verknüpfen.
- **Eigener Zustand:** ein zweiter `AppState`, aus dem echten geklont, mit eigenem Store,
  eigenen Tokens (eigener Ed25519-Schlüssel in der Sandbox-DB, gleicher Aussteller), einem
  Mailer, der nichts verschickt, eigenem Realtime-Hub, eigenen Uploads und Limits und ohne
  IP-Sperren. Einstellungen, Schalter, Branding, Send-Domains und GeoIP teilt er mit dem echten,
  damit `/api/config`, Richtlinien und `/uwu/v1/info` genau gleich aussehen. Kein Push an echte
  Geräte, keine Mail, keine Webhooks.
- **Weiche** (`honeypot::dispatch`, äußerste Middleware, vor IP-Sperre und Metriken): eine
  Anfrage geht in den Sandbox-Router, wenn
  - ein Bearer- oder `access_token`-JWT mit dem Sandbox-Schlüssel signiert ist (die IDs der
    Köder werden im Speicher gehalten, Prüfung ohne DB),
  - `/identity/connect/token` mit `grant_type=password` und einem Köder-Benutzernamen, mit
    `refresh_token`, dessen Hash in der Sandbox-DB liegt, oder mit `client_id=user.<Köder-ID>`,
  - `/identity/accounts/prelogin` (und `/api/accounts/prelogin`) mit einer Köder-Adresse.

  Alles andere bleibt im echten Router. Ist der Schalter aus, gibt es keine Weiche: Köder-Adressen
  sind dann unbekannte Konten.
- **Seed:** Der Admin gibt im Portal Adresse, Name und Köder-Passwort ein. Der Browser leitet mit
  `uwulock-core` (WASM) Master-Key und Hash ab, erzeugt Nutzer-Schlüssel und RSA-Paar, würfelt aus
  den de/en-Vorlagen einen Schein-Tresor (Logins, Notizen, Karten, Identitäten, WLAN, SSH) mit
  Ordnern und verschlüsselt alles. Der Server bekommt nur `email`, `name`, KDF,
  `masterPasswordHash`, `key`, `keys` und die verschlüsselten Einträge/Ordner, speichert sie als
  Seed in der Haupt-Datenbank (geht ins Backup) und baut daraus das Sandbox-Konto. Fehlt die
  Sandbox-DB oder ein Konto darin (neuer Server nach Wiederherstellung), wird es beim Start neu
  aufgesetzt. „Zurücksetzen“ im Portal tut dasselbe auf Wunsch.
- **Was der Angreifer darf:** alles, was die Clients tun, in der Sandbox: Einträge, Ordner,
  Sends, Anhänge bis 1 MiB. Grenzen je Köder: 1 000 Einträge, 100 Ordner, 50 Sends, 20 MiB Dateien;
  je Köder und IP 120 Anfragen pro Minute, je IP über alle Köder 300 pro Minute; Bodys bis 2 MiB.
  Darüber antwortet die Sandbox, wie der echte Server bei einer Grenze antwortet (400 bzw. 429).
- **Sicherheitsänderungen** (Masterpasswort, KDF, E-Mail, Zwei-Schritt-Anmeldung, Konto löschen):
  „angenommen aussehen, nur protokollieren“. Der echte Handler läuft in der Sandbox und gibt seine
  echte Antwort (gleiche Form, gleiche Fehler bei falschem altem Passwort), danach werden die
  Zugangsdaten des Köders aus dem Seed wiederhergestellt (Hash, KDF, Schlüssel, Adresse,
  Zwei-Schritt-Einträge gelöscht). Konto löschen setzt den Köder aus dem Seed neu auf.
  Schlüsselrotation bleibt stehen (sie ändert das Passwort nicht). Jede dieser Aktionen steht im
  Aktionsprotokoll.
- **Protokoll:** jede Sandbox-Anfrage (Methode, Route, Status, IP, UA, Zeit) in
  `honeypot_actions` der Haupt-Datenbank.

## Ablauf eines Treffers

1. Die Antwort an den Angreifer wird genau wie sonst erzeugt (siehe unten), der Treffer wird
   danach in einer eigenen Task verbucht.
2. `honeypot_hits` bekommt eine Zeile.
3. **IP-Sperre:** ist `blockIps` an, kommt die Adresse für `blockDays` (30) Tage in die
   bestehenden IP-Sperren (`ip_blocks`, Grund `honeypot: …`). Sie gilt nur für echte Konten,
   weil die Sandbox keine Sperren kennt. Ausnahme: bei Kanarien-Treffern wird nicht gesperrt,
   wenn der Besitzer sich in den letzten 30 Tagen von dieser Adresse erfolgreich angemeldet hat
   (Ereignis `login` oder `devices.last_ip`); dann nur Hinweis und Admin-Meldung, `spared = true`.
   Eine Sperre, die schon besteht, wird nicht verkürzt.
4. **Admin-Benachrichtigung:** neues Ereignis `honeypotHit` der bestehenden Kanäle, aktiv solange
   es in der letzten Stunde Treffer gab (Text nur mit Anzahl, ohne Konto).
5. **Kanarien:** der Besitzer bekommt den Sicherheitshinweis `canaryTriggered` (Liste im
   Web-Tresor und Mail über den bestehenden Bündel-Versand).

## Gleiche Zeit, gleiche Antwort

- Fallen-Adressen und Kanarien-Logins sind keine Konten. Die Anmeldung läuft durch denselben Weg
  wie eine unbekannte Adresse: gleiche Versuchszähler, `verify_login` hasht trotzdem, gleiche
  Fehlermeldung, gleiches Prelogin (`stand_in_kdf`). Der Treffer wird erst nach der Antwort
  gebucht. Es gibt also keinen Unterschied in Form, Kopfzeilen, Text oder Arbeit.
- Köder-Konten sind echte Konten in der Sandbox und laufen durch denselben Code. Ihr Prelogin
  liefert ihre echte KDF, wie bei echten Konten.
- `/r/<token>` antwortet für unbekannte Tokens mit derselben Seite; nur ein gültiges Token
  erzeugt einen Treffer. Das Formular speichert nur, dass etwas eingegeben wurde, und den
  Benutzernamen (gekürzt auf 200 Zeichen); das Passwortfeld wird nie gelesen.

## Registrierung und Einladungen

Eine Adresse, die Köder oder Falle ist, kann nicht eingeladen oder registriert werden
(400 `honeypot_address` im Admin-Portal; bei der Registrierung dieselbe Meldung wie bei einer
ungültigen Einladung), bis der Admin die Falle löscht. Umgekehrt kann keine Falle auf einer
Adresse angelegt werden, die ein Konto oder eine offene Einladung hat (409 `exists`).

## Grenzen (bewusst)

- Realtime (`/uwu/v1/realtime`) und SignalR für Köder laufen über die Sandbox, soweit sie das
  Token in der Anfrage tragen; das WebSocket-`auth` als erste Nachricht kennt die Weiche nicht,
  dort bekommt der Köder keinen Push (die Clients synchronisieren trotzdem).
- Öffentliche Sends aus der Sandbox (`/send/...`) antworten 404.
- Passkey-, SSO- und „Anmelden mit Gerät“-Anmeldungen an Köder-Konten werden nicht in die Sandbox
  geleitet.
- Eine gesperrte IP sieht echte Konten mit 403, Köder aber offen. Das ist so gewollt (der
  Schein-Tresor bleibt offen).
- Ändert der Angreifer das Masterpasswort, sieht das angenommen aus; die nächste Anmeldung mit
  dem neuen Passwort scheitert aber wie bei einem falschen Passwort.

## Tests

In der einen Test-Binary der API (`crates/uwulock-api`, Modul `honeypot`):
Antwortgleichheit Falle/unbekannt/falsches Passwort (Status, Kopfzeilen, Body, Prelogin), keine
Verbindung von Sandbox zu echten Daten, IP-Sperre gilt für echte Konten und nicht für den Köder,
Ausnahme für Besitzer-IPs, Schalter aus = 404, Grenzen (Kanarien je Nutzer, Sandbox-Grenzen,
Rate). E2E in `uwulock-e2e`: Anmeldung an einem Köder mit echtem Client-Ablauf, wenn machbar.

## Stand

- [x] Plan und API-Vertrag (dieser Commit)
- [x] Migration, Store, Weiche, Sandbox
- [x] API, `/r/<token>`, Treffer-Ablauf
- [x] Admin-Portal, Web-Tresor
- [x] Tests, Doku, CHANGELOG
- [ ] E2E mit echtem Bitwarden-Client gegen ein Köder-Konto
