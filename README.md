# SC Manager

Bis 1.10.0 hieß die App „S.A.R.A.H. Companion“. Container, Image, Ordner und Datenverzeichnis heißen weiter `sarah-companion`, damit ein Update
ohne neue Einrichtung läuft. S.A.R.A.H. ist und bleibt der Name der KI in der Firewall.

Die Web-App zu S.A.R.A.H., der KI in deiner OPNsense (Plugin os-scdeck). Für Handy und Desktop, installierbar wie eine App.

- **Kern**: die Lage wie in OPNsense, mit Fakten und dem Verlauf der letzten Analysen. „Jetzt analysieren“ per Fingertipp.
- **Aufträge**: Gib ihr Aufgaben, zum Beispiel *„Prüfe, warum das Gerät kamera-hof Probleme macht“*. Auch per Sprache. Sie antwortet mit dem, was sie in den Daten findet, und bietet Maßnahmen an, die **du** bestätigst.
- **Befunde**: ihre Untersuchungen (was sie sich angesehen hat, Urteil, Plan) und ihre Verbesserungsvorschläge. Ein Gerät kannst du selbst untersuchen lassen.
- **Monitor**: die Logs der Firewalls live, einzeln und alle zusammen wie im Plugin, für eine, mehrere oder alle Firewalls, mit denselben Filtern. Darunter das Archiv, die hier gesammelten Protokolle: Bedrohungen mit Virenfunden, Anwendungen (je Gerät und jede Verbindung mit Regel und Grund), Firewall-Verkehr, System. Zeitraum, Suche, Filter per Antippen eines Werts („ohne“ schließt aus), Verlauf und Top-Listen, Details mit Rohdaten, CSV. Braucht den SC Manager (5b).
- **Vorfälle**: wie im DECK mit Risikowert, Quellen, Zeitverlauf und „Warum dieser Wert“. Status setzen, Notizen, an S.A.R.A.H. übergeben. Eine Meldung über einen Vorfall öffnet direkt diese Ansicht.
- **Aktionen**: was sie getan hat, mit Probezeit und **Veto**. Dazu der **Not-Aus**.
- **Wochenbericht** (ab 1.10.0, Plugin ab 2.0.31): Vorfälle, neue Geräte, gesperrte Verbindungen und Änderungen der letzten Woche, unter *Mehr*. Ab Werk aus. Einschalten im DECK unter *Einstellungen › Wochenbericht*.
- **Meldungen**: nach einem Scan, der nicht ruhig ist; bei einem Vorfall; wenn sie selbst gehandelt hat; wenn etwas auf dich wartet; wenn die Firewall nicht erreichbar ist. **Ein ruhiger Scan meldet sich nie.** Mit Ruhezeiten.

```
Handy / Desktop  ──https──►  SC Manager (Docker)  ◄──eigene Verbindung, Port 6515──  OPNsense (Plugin os-scdeck)
 nur die Oberfläche           prüft Login und Freigabe,                                S.A.R.A.H., jede Firewall
 und dein Passwort            schickt Push                                             meldet sich selbst
```

**In OPNsense ist nichts vorzubereiten.** Kein Benutzer, kein Recht, kein API-Schlüssel (ab 1.19.0, Plugin ab 2.4.0). Die Firewall meldet sich selbst beim SC Manager.

## 1. Firewall verbinden

1. SC Manager installieren (Abschnitt 2) und mit `UI_PASSWORD` anmelden.
2. Unter *Firewalls › Firewall hinzufügen* einen Code erzeugen.
3. In OPNsense unter *SC Deck › System › SC Manager* den Code eingeben und die Zahl auf beiden Seiten vergleichen.
4. Dort wählen, was der SC Manager darf: **Vollständig verwaltet** oder je Bereich. Ohne diese Zustimmung sieht er nur, dass die Firewall lebt.

| Seite | Bereich auf der Firewall |
|---|---|
| Kern, Vorfälle, Anwendungen ansehen | Logs und Auswertungen |
| Schutz ansehen | Schutzprofile |
| Aktionen | der passende Bereich mit voller Freigabe, dazu dein Freigabe-Passwort |

**Bestehende Einrichtung mit Benutzer und Schlüssel:** `OPNSENSE_URL`, `OPNSENSE_KEY` und `OPNSENSE_SECRET` gelten weiter, es ändert sich nichts. Willst du umsteigen, verbinde die Firewall, lass danach die drei Felder leer und lösche in OPNsense den Benutzer selbst. SC Manager fasst ihn nie an. Das Recht dafür heißt „DECK: S.A.R.A.H. (Apps)“.

## 2. Installieren: GitHub baut, Unraid zieht

Wie bei deinen anderen Apps: Du schiebst den Code mit GitHub Desktop nach GitHub, **GitHub baut das Image selbst** und legt es auf `ghcr.io/xruchai86/sarah-companion` ab; Unraid zieht es von dort. Kein Docker auf deinem Rechner nötig.

**Einmalig einrichten**

1. GitHub Desktop: *File › New repository* → Name `sarah-companion`. **„Keep this code private“ nicht ankreuzen** (sonst kann Unraid die Vorlage und das Symbol nicht lesen und das Paket ist privat).
2. Den Inhalt dieses Archivs **direkt in den Repository-Ordner** kopieren, sodass `Dockerfile`, `sarah-companion.xml` und der Ordner `.github` im obersten Ordner liegen, **nicht** in einem Unterordner `sarah-companion/sarah-companion/`. Der Ordner `.github` muss mit.
3. GitHub Desktop: *Commit to main* → *Publish repository* (später: *Push origin*).
4. Auf github.com im Repository den Reiter **Actions** öffnen: Der Lauf „docker“ baut das Image (ca. 3 bis 5 Minuten). **Grün = fertig.** Rot: auf den Lauf klicken, der rote Schritt zeigt die Fehlermeldung.
5. Das Paket **öffentlich** stellen (sonst kann Unraid es nicht laden): github.com/xruchai86 › *Packages* › `sarah-companion` › *Package settings* › *Change visibility* › *Public*.
6. Unraid: `https://github.com/xruchai86/sarah-companion` dort als Vorlagen-Quelle eintragen, wo du es auch bei deinen anderen Apps getan hast. Alternativ die Datei `sarah-companion.xml` nach `/boot/config/plugins/dockerMan/templates-user/` kopieren. Dann *Docker › Container hinzufügen › sarah-companion*, Passwort eintragen, *Apply*.

**Danach:** Jeder Push auf `main` baut ein neues Image (`latest`). In Unraid reicht *Aktualisieren*. Mit einem Tag wie `v1.0.2` (GitHub Desktop: *History › Rechtsklick › Create Tag*) gibt es zusätzlich ein Image mit dieser Versionsnummer.

Die Tests laufen vor jedem Bau; ein Fehler darin stoppt die Veröffentlichung, es entsteht kein kaputtes Image.

**Gepflegt und nachprüfbar:** Vor jedem Bau prüft `pip-audit` die eingefrorenen Abhängigkeiten auf bekannte Schwachstellen (ein Fund stoppt den Bau). Dependabot schlägt jede Woche Updates für Python-Pakete, das Basisimage und die GitHub-Actions vor; du siehst sie unter *Pull requests* und übernimmst sie mit einem Klick, der Bau prüft sie vorher. Jedes Image trägt eine Stückliste (SBOM) und einen Herkunftsnachweis. Das Image selbst wird in zwei Stufen gebaut: Im laufenden Container gibt es weder `pip` noch Bauwerkzeuge, er läuft nie als root, nur `/data` ist beschreibbar.

| Meldung | Ursache |
|---|---|
| Unraid: `pull access denied` / `unauthorized` | Das Paket ist noch **privat** (Schritt 5), oder du hast es mit anderem Namen angelegt. |
| Unraid: `manifest unknown` / `not found` | Der Lauf in *Actions* ist noch nicht grün, oder er war rot. |
| Actions: „Workflow not found“ / nichts läuft | `.github/workflows/docker.yml` liegt nicht im obersten Ordner (verschachtelt kopiert, oder `.github` vergessen). |
| Actions rot im Schritt *Tests* | Die Meldung im Log lesen; die Tests prüfen auch, dass Vorlage, Workflow und Dockerfile zusammenpassen. |
| Actions rot im Schritt *login* / `write_package` | Repository › *Settings › Actions › General › Workflow permissions*: **Read and write permissions**. |

**Ohne GitHub (lokal, z. B. Docker Compose):** `docker-compose.yml` zieht dasselbe Image. Zum lokalen Bauen die Zeile `# build: .` statt `image:` einschalten und `docker compose up -d --build`.

**Nur mit `OPNSENSE_URL`:** Beim ersten Kontakt merkt sich der Container den SHA-256-Fingerabdruck des Zertifikats der Firewall (selbst signiert ist in Ordnung). Ändert sich das Zertifikat später, sendet er **nichts mehr**, bis du unter *Mehr › Verbindung* mit deinem Passwort bestätigst. Hast du ein Zertifikat einer echten Zertifizierungsstelle: `OPNSENSE_VERIFY=system`.

### Aktualisieren

1. Den Ordner `/mnt/user/appdata/sarah-companion` sichern (Container dafür kurz stoppen).
2. In GitHub Desktop **Fetch / Pull**, dann den Inhalt des neuen Ordners in das Repository kopieren (ersetzen), Commit, **Push**.
3. Auf github.com unter **Actions** warten, bis der Lauf grün ist, dann in Unraid **Aktualisieren**.

Die Datenbank stellt sich beim ersten Start selbst um, geprüft mit einer Datenbank aus 1.8.5. Zurück auf eine ältere Version nur mit der Sicherung aus Schritt 1.

## 3. HTTPS: der SC Manager holt sein Zertifikat selbst (ab 1.16.0)

Der einfachste Weg, wenn deine Domain bei Cloudflare liegt: **System › Zertifikat**. Der SC Manager holt das Zertifikat bei Let's Encrypt und erneuert es von selbst. Von außen muss er dafür nicht erreichbar sein, denn der Nachweis läuft über einen DNS-Eintrag.

1. Bei Cloudflare unter *Mein Profil › API-Token* ein Token anlegen: Vorlage „Edit zone DNS“, bei den Zonen **nur diese eine Domain**.
2. In der App unter **System › Zertifikat** den Namen (zum Beispiel `manager.deine-domain.de`) und das Token eintragen, den Bedingungen zustimmen, mit deinem Passwort bestätigen.
3. In Unbound einen Host-Override anlegen: der Name zeigt auf die IP des Containers.
4. Danach öffnest du die App unter `https://manager.deine-domain.de:8085`. Die alte http-Adresse zeigt nur noch einen Hinweis dorthin.

- Zuerst läuft ein Test bei der Testumgebung von Let's Encrypt. Erst wenn er klappt, wird das echte Zertifikat geholt.
- Erneuert wird, wenn Let's Encrypt es empfiehlt, sonst nach zwei Dritteln der Laufzeit. Feste Tage gibt es nicht, weil die Laufzeiten kürzer werden. Klappt es nicht, versucht er es nach 1, 6 und dann alle 24 Stunden wieder. Sind keine 14 Tage mehr übrig, bekommst du eine Meldung.
- Das Token liegt nur in `/data/letsencrypt.json` (Rechte 600). Es erscheint weder in der App noch im Log. Nur der Inhaber sieht diese Seite.
- Der Container muss `api.cloudflare.com` und `*.api.letsencrypt.org` erreichen. **Nimm ihn auf der Firewall von der Entschlüsselung aus**, sonst bricht er diese Verbindungen ab.
- Der Name steht danach in öffentlichen Listen aller Zertifikate.
- Port 6514 und 6515 behalten ihr eigenes Zertifikat, denn die Firewalls haben es sich gemerkt.
- Gibt es auch ein Zertifikat von der Firewall (nächster Abschnitt), gilt das eigene, solange es gültig ist.

## 3a. HTTPS mit dem Zertifikat deiner OPNsense (ACME)

Hat dein ACME-Client auf der OPNsense ein Zertifikat für einen Namen wie `sarah.deine-domain.de`, kann die App es direkt nutzen: Die Firewall lädt es nach jeder Erneuerung per SFTP in den Datenordner, die App merkt das von selbst. Dann laufen **Push-Meldungen und die Installation als App ohne Traefik**. Die App bekommt dafür **keinerlei zusätzliche Rechte** an der Firewall.

Auf Unraid bekommt dafür der Benutzer `smb` **nur SFTP** und sieht **nur den Zertifikatsordner** (abgeschottet, nur mit dem Schlüssel der Firewall). Sonst könnte jemand, der die Firewall übernimmt, mit diesem Schlüssel alle Shares lesen. Die Schritte gelten für Unraid 7 (geprüft an einer echten Installation, siehe „Wenn es klemmt“).

### 1. OPNsense: Automatisierung anlegen

*Dienste › ACME Client › Automatisierungen › +*, oben links **„Erweiterter Modus“** einschalten.

| Feld | Wert |
|---|---|
| Befehl ausführen | Lade das Zertifikat via SFTP hoch |
| SFTP-Host / Port | IP von Unraid / `22` |
| Benutzername | `smb` |
| Identitätstyp | `ECDSA` (oder `ed25519`) |
| Remote-Pfad | `/tls` (der abgeschottete Ordner, siehe unten) |
| Gruppe (chgrp) | `100` |
| Rechte Zertifikat / Schlüssel | `0640` / `0640` |
| Host-Schlüssel | leer lassen |

Speichern, dann **„Identität anzeigen“** klicken. Der Schlüssel erscheint im Kasten oben bei „Erforderliche Parameter“. Kopiere die **ganze Zeile** inklusive `restrict,command=…,from=…` am Anfang: Das Plugin schränkt den Schlüssel damit selbst ein.

Gruppe `100` und `0640` sind wichtig: Der Container läuft als Benutzer 99 / Gruppe 100 und muss den Schlüssel lesen können.

### 2. Unraid: einmalig per Shell

SSH einschalten (*Settings › Management Access › Use SSH*), dann:

**Schlüssel ablegen.** Kein `nano` verwenden, das bricht die lange Zeile um:
```
cat > /boot/config/ssh/smb.pub <<'EOF'
HIER DIE GANZE ZEILE AUS OPNSENSE
EOF
```

**SSH-Zusatz für `smb`:**
```
cat > /boot/config/ssh/smb-sftp.conf <<'EOF'
# SFTP only for smb: certificate upload from the OPNsense ACME client
Match User smb
    AuthorizedKeysFile /etc/sftp-keys/%u
    ChrootDirectory /var/sftp/smb
    ForceCommand internal-sftp -d /tls
    PasswordAuthentication no
    AllowTcpForwarding no
    X11Forwarding no
    PermitTTY no
EOF
```

### 3. Unraid: Startskript

Unraid läuft aus dem Arbeitsspeicher, `/etc` ist nach jedem Neustart wieder leer. Deshalb das Plugin **User Scripts**: neues Skript, Zeitplan **„At Startup of Array“** (vorher gibt es `/mnt/user` nicht):

```
#!/bin/bash
# SFTP for smb: only the certificate folder, only with the firewall's key
SRC=/mnt/user/appdata/sarah-companion/tls
CFG=/etc/ssh/sshd_config
KEYS=/etc/sftp-keys                       # NOT under /etc/ssh: Unraid makes everything there 600 on restart
KEY=/boot/config/ssh/smb.pub
[ -s "$KEY" ] || { echo "Kein Schlüssel für smb gefunden"; exit 1; }

mkdir -p "$SRC" /var/sftp/smb/tls "$KEYS"
chown nobody:users "$SRC" && chmod 775 "$SRC"
chown root:root /var/sftp /var/sftp/smb "$KEYS" && chmod 755 /var/sftp /var/sftp/smb "$KEYS"
mountpoint -q /var/sftp/smb/tls || mount --bind "$SRC" /var/sftp/smb/tls
install -o root -g root -m 644 "$KEY" "$KEYS/smb"

cp "$CFG" "$CFG.vorher"
grep -qE '^AllowUsers.*\bsmb\b' "$CFG" || sed -i 's/^AllowUsers root$/AllowUsers root smb/' "$CFG"
grep -q '^Match User smb' "$CFG" || { echo; cat /boot/config/ssh/smb-sftp.conf; } >> "$CFG"

if sshd -t; then
    /etc/rc.d/rc.sshd restart && echo "SFTP für smb bereit"
else
    cp "$CFG.vorher" "$CFG"; echo "Fehler in der SSH-Einstellung - alten Zustand wiederhergestellt"
fi
```

Einmal **„Run Script“** ausführen: Es muss „SFTP für smb bereit“ melden. Ist die neue SSH-Einstellung fehlerhaft, stellt das Skript die alte wieder her, **bevor** SSH neu startet, dein Zugang als `root` geht also nie verloren.

### 4. Testen

OPNsense: **„Verbindung testen“** (macht eine echte Probe mit Hochladen und Löschen), erwartet „Connection and upload test succeeded“. Dann die Automatisierung beim Zertifikat eintragen (*Zertifikate › bearbeiten › Automatisierungen*) und einmal **Erneuern** klicken. Danach liegen auf Unraid `fullchain.pem` und `key.pem` unter `/mnt/user/appdata/sarah-companion/tls/<name>/`.

### 5. DNS und Aufruf

Ein Host-Override in Unbound: `sarah.deine-domain.de` → IP des Containers. Die App findet das Zertifikat innerhalb einer Minute und schaltet auf HTTPS um: `https://sarah.deine-domain.de:8085`. *System › Zertifikat* zeigt Name, gültig bis und Aussteller.

### Wenn es klemmt

```
grep -i "sshd" /var/log/syslog | tail -n 6
```

| Meldung | Ursache und Abhilfe |
|---|---|
| `Failed publickey for smb` | Schlüsselzeile umgebrochen oder unvollständig: Datei per `cat <<'EOF'` neu schreiben und das Skript erneut ausführen. `wc -l /etc/sftp-keys/smb` muss `1` zeigen, `ssh-keygen -lf /etc/sftp-keys/smb` den Fingerabdruck, den auch das Protokoll nennt |
| `Failed publickey` trotz richtiger Datei | Ordner mit dem Schlüssel nicht lesbar für `smb` (`ls -ld /etc/sftp-keys` muss `drwxr-xr-x` zeigen). Der Schlüssel darf **nicht** unter `/etc/ssh/` liegen: Unraid setzt dort beim SSH-Start alles auf `600` |
| `not allowed because not listed in AllowUsers` | Das Skript lief nicht: „Run Script“ |
| `bad ownership or modes for chroot directory` | `/var/sftp` oder `/var/sftp/smb` gehört nicht `root` mit `755`: Skript erneut ausführen |
| App zeigt „nicht lesbar“ | Gruppe `100` und Rechte `0640` in der Automatisierung fehlen |
| Mehrere Fehlversuche hintereinander | SSH bremst die Firewall danach 5 Sekunden aus: kurz warten |

Wirksame Einstellungen für `smb` zeigt: `sshd -T -C user=smb,host=x,addr=1.2.3.4 | grep -iE "chroot|forcecommand|authorizedkeysfile"`.

**Alternative: HTTPS über einen Proxy.** Siehe den nächsten Abschnitt.

## 3b. HTTPS über einen Proxy (Traefik o. Ä.) (nötig für Push und „App installieren“)

Browser erlauben Push und Installation nur über **https** (oder `localhost`). Ohne https läuft die App trotzdem, aber ohne Meldungen. Beispiel mit Traefik (`TRUST_PROXY=1` setzen):

```yaml
    labels:
      - traefik.enable=true
      - traefik.http.routers.sarah.rule=Host(`sarah.example.org`)
      - traefik.http.routers.sarah.entrypoints=websecure
      - traefik.http.routers.sarah.tls.certresolver=letsencrypt
      - traefik.http.services.sarah.loadbalancer.server.port=8080
```

Willst du sie nicht ins Internet stellen: Erreichbar nur im Heimnetz oder über dein VPN reicht. Die Push-Nachrichten selbst laufen über den Push-Dienst deines Browsers (bei Android Google, bei Firefox Mozilla, bei Apple Apple); der Inhalt ist Ende-zu-Ende verschlüsselt, der Dienst sieht nur, dass es eine Nachricht gibt. Willst du das nicht: `NTFY_URL` und `NTFY_TOPIC` für einen eigenen ntfy-Server setzen.

## 4. Auf dem Handy

1. Adresse öffnen, Passwort eingeben.
2. **Android (Chrome):** Menü › *App installieren* oder *System › App und Aussehen › Installieren*.
   **iPhone/iPad (Safari, ab iOS 16.4):** Teilen › *Zum Home-Bildschirm*. Erst dann sind Push-Meldungen möglich.
3. *System › Benachrichtigungen › Einschalten*, Erlaubnis geben, mit *Test* prüfen.

## 5. Wann eine Meldung kommt

| Meldung | Wann |
|---|---|
| Scan | Ein **fertiger** Scan ist *Beobachten* oder *Alarm* (mindestens die gewählte Stufe). Ruhig → nie. |
| Vorfall | Ein Vorfall öffnet sich, auch zwischen den Scans. |
| Eingriff | S.A.R.A.H. hat selbst gehandelt (mit Hinweis aufs Veto) oder ein Eingriff schlug fehl. |
| Untersuchung | Ergebnis *verdächtig* oder *gefährlich*. |
| Wartet auf dich | Ein neuer Vorschlag braucht deine Entscheidung. |
| Wochenbericht | Montags, sobald er fertig ist. Nur wenn er im DECK eingeschaltet ist (Plugin ab 2.0.31). |
| Firewall nicht erreichbar | Seit 10 Minuten keine Verbindung, und wenn sie wieder da ist. Ein **geändertes Zertifikat** sofort. |

Beim ersten Start meldet sie nichts Altes (nur ab jetzt). In den **Ruhezeiten** kommt nur ein Alarm durch; alles andere wartet und kommt als **eine** Sammelmeldung. Auf dem Startbildschirm zeigt die App die Zahl der wartenden Vorschläge als Zähler am Symbol (wo das Gerät es kann).

## 5b. Die Protokolle der Firewall (ab 1.2.0, Plugin ab 0.60)

Damit die OPNsense nicht selbst auswerten muss, schickt sie ihre Protokolle hierher: Suricata (Alarme), Proxy und nDPI (Anwendungen,
Sperren, Virenfunde), das Firewall-Protokoll und Anmeldungen. Gesendet wird von **syslog-ng der OPNsense** (kein Python, kaum Last), verschlüsselt mit TLS, gespeichert in DuckDB unter `/data/analyzer`.

**Ist die Firewall mit dem SC Manager verbunden, geht das von selbst** (ab Plugin 2.3.0). Nötig ist nur die Zustimmung auf der Firewall: „Vollständig
verwaltet“ oder der Bereich „Logs und Auswertungen“. Die Protokolle kommen über Port **6515**, den die Verbindung schon benutzt. Jede Firewall hat dafür
einen eigenen Schlüssel, und jede Zeile bleibt bei ihrer Firewall. Eine frühere Einrichtung zum selben SC Manager wird ersetzt, sobald ihr Puffer leer
ist, doppelt kommt nichts. Ausschalten und auswählen: in OPNsense unter Protokolle an den SC Manager.

Nur ohne diese Verbindung ist der Weg von Hand nötig:

1. Port **6514** am Container freigeben (Unraid-Vorlage: „Protokolle-Port“).
2. In der App unter **System › Verbindung** das Zertifikat aufklappen und kopieren (der Container stellt es beim ersten Start selbst aus).
3. In OPNsense **SC Deck › S.A.R.A.H. › Modell und Zugang › Protokolle an den SC Manager**: Adresse des Unraid-Servers, Port 6514, TLS, das Zertifikat einfügen, speichern.
4. Unter **System › Verbindung** steigen „empfangen“ und „geschrieben“. In OPNsense zeigt der Reiter, was übergeben, wartend und verworfen ist.

- **Anwendungen, Regeln und Virenfunde** (ab 1.9.0, Plugin ab 2.0.30): Im DECK unter S.A.R.A.H. › Modell und Zugang › Protokolle an den SC Manager den Haken
  **„Anwendungen (Proxy, nDPI)“** setzen und speichern. Bei einer bestehenden Einrichtung ist er zuerst aus. Ohne ihn zeigt „Anwendungen › Je Gerät“
  trotzdem alles, „Verbindungen“ bleibt leer und sagt, warum. Suricata sieht seit Plugin 2.0 nur noch Richtlinien mit IPS-Profil.
- Die Firewall behält ihr Verbindungsprotokoll höchstens 7 Tage. Hier bleiben die Zeilen `ANALYZER_DAYS` (30 Tage) und Stundenwerte 400 Tage. Wer das
  nicht möchte, stellt `ANALYZER_DAYS` und `ANALYZER_HOURLY_DAYS` kleiner (in Unraid beide als Variable selbst hinzufügen, falls sie fehlen).
- Über Port 6514 darf nur die Firewall aus `OPNSENSE_URL` senden (oder wer in `ANALYZER_ALLOW` steht). Über die Verbindung sendet jede verbundene Firewall mit Zustimmung.
- Die Firewall vertraut **genau diesem** Zertifikat; ein anderes lehnt sie ab.
- Aufbewahrung: `ANALYZER_DAYS` (30 Tage) und `ANALYZER_MAX_GB` (20 GB), die ältesten Tage gehen zuerst.
- Ist der Container weg, puffert die Firewall bis zu 100 MB auf ihrer Platte und liefert nach.
- `ANALYZER_PORT=0` schaltet den Empfang auf Port 6514 ab. Die Protokolle über die Verbindung kommen trotzdem.
- **S.A.R.A.H. fragt das Modell über SC Manager** (ab 1.5.0, Plugin ab 0.63, nur Ollama): Die Firewall stellt die Fragen und prüft jede
  Antwort, der Container wartet auf Ollama. Die Ollama-Adresse kommt aus den S.A.R.A.H.-Einstellungen der Firewall; der Container muss sie
  erreichen. Cloud-Modelle fragt weiter die Firewall (ihre Schlüssel bleiben dort). `SARAH_RUNNER=0` schaltet es ab.
- **Lieferung an die Firewall** (ab 1.4.0, Plugin ab 0.62): Jede Minute liefert der SC Manager der Firewall die fertig zerlegten Datensätze, die das DECK braucht
  (Alarme; bei Plugins vor 2.0.28 auch TLS/HTTP je Gerät). Die Firewall liest eve.json dann nicht mehr selbst. Kommt 10 Minuten lang keine Lieferung, liest sie wieder selbst.
  Unter **System › Verbindung** steht, wann zuletzt geliefert wurde; im DECK unter S.A.R.A.H. › Modell und Zugang › Protokolle an den SC Manager „SC MANAGER“.

## 5b2. Mehrere Benutzer (ab 1.15.0)

- **Inhaber** bist du: das Passwort aus `UI_PASSWORD`, den Namen kannst du beim Anmelden leer lassen. Unter **System › Mein Zugang** schaltest du einen zweiten
  Faktor ein (empfohlen). Handy und Rettungscodes weg? `UI_RESET_2FA=1` setzen, Container neu starten, anmelden, Einstellung wieder entfernen.
- **Weitere Benutzer** legst du unter **System › Benutzer** an. Rechte gibt es je Bereich (Eigene, Freunde & Familie, Kunden) und je Firewall: Ansehen, Vorbereiten
  oder Freigeben. S.A.R.A.H. hat ein eigenes Recht, weil dort Gerätenamen und besuchte Adressen stehen.
- Der neue Benutzer meldet sich mit seinem Namen und dem Startcode an (7 Tage gültig) und legt dann ein eigenes Passwort und den zweiten Faktor fest. Ohne beides kommt er nicht weiter.
- Zum Freigeben bekommt er einen Freigabe-Code und legt damit ein eigenes Freigabe-Passwort fest. Deines muss niemand kennen.
- **System › Protokoll** zeigt, wer wann was getan hat. Alles liegt im Datenordner (`users.json`, `protokoll.jsonl`), Passwörter nur als Prüfwert.

## 5c. Mehrere Firewalls an einem Ort (ab 1.11.0, Plugin mit dem Menüpunkt System › SC Manager)

Seit 1.14.0 ist die ganze App der SC Manager: Er beginnt mit dem **Kern**, dort steht der Zustand aller Firewalls. Das Menü hat sechs Punkte (Kern,
Firewalls, Vorfälle, Monitor, Verwalten, System), am Handy liegt System hinter dem Rad oben rechts. Alte Adressen führen weiter hin. Die frühere Ansicht
gibt es seit 1.16.0 nicht mehr, `/alt` führt in die neue.

Der SC Manager sieht Zustand, Fassungen, Auslastung, Dienste, Zonennamen, Anzahl der Geräte und der
offenen Vorfälle. Ändern kann sie ab Werk nichts. Gemeinsame Listen gibt es ab 1.12.0, siehe unten.
Die Seite „Was schon geht“ nennt, was heute möglich ist und was noch kommt.

1. Port **6515** am Container freigeben (Unraid-Vorlage: „Firewalls-Port“). Nicht ins Internet freigeben, entfernte Firewalls kommen durch einen Tunnel.
2. Im SC Manager „Firewall hinzufügen“. Als Adresse die des Rechners eintragen, auf dem der Container läuft, nicht die eines Proxys davor.
3. Den Code auf der Firewall unter **System › SC Manager** einfügen. Er gilt 10 Minuten und nur einmal.

**Entfernte Firewall** (anderer Internetanschluss): Zuerst eine Firewall im Netz des SC Managers verbinden. Dort unter **System › SC Manager** bei
„Entfernte Firewalls hereinlassen“ einen Weg einschalten. Danach steht er in der App unter „Entfernt“ zur Wahl.

| Weg | Wann |
|---|---|
| WireGuard, empfohlen | Der Anschluss zu Hause ist von außen erreichbar. Kein fremder Dienst. Die entfernte Firewall zeigt einen Antwortcode, den du in der App einfügst. |
| Tailscale, NetBird | Der Anschluss hat keine eigene öffentliche Adresse. Beide Firewalls melden sich beim selben Dienst an. Den Schlüssel dafür gibst du nur auf der Firewall ein. |
| Vorhandener Tunnel | Die Standorte sind schon verbunden. |

4. Beide Seiten zeigen eine sechsstellige Zahl. Sind sie gleich, in der App bestätigen. Erst dann sendet die Firewall Daten.

Die Firewall ruft immer selbst an, etwa jede Minute, und prüft den Fingerabdruck unseres Zertifikats, bevor sie etwas sendet. In `/data/fleet` steht
von jeder Firewall nur eine Prüfsumme ihres Schlüssels. Dieser Ordner gehört in die Sicherung: ohne ihn müssen alle neu gekoppelt werden.
`HUB_PORT=0` schaltet den Empfang weiterer Firewalls aus.

### Main-Profil (ab 1.13.0, Plugin ab 2.2.0)

Eine deiner eigenen Firewalls dient als Vorlage für andere. Unter **Main-Profil** übernimmst du ihre Richtlinien, Zonen, Objekte, Schutzprofile und
Aliase in den SC Manager. Passwörter, VPN-Tunnel und WAN-Adressen verlassen die Firewall nicht.

1. Unter **Main-Profil** die Firewall wählen, die als Vorlage dient.
2. Bei der neuen Firewall auf **Einrichten** gehen und ihre Interfaces zuordnen.
3. Offene Punkte entscheiden: unbekannte Netze, gleichnamige Aliase, Sperren, die nicht ganz passen.
4. Vorschau prüfen. Dort steht auch, was nicht übertragen wird und warum.
5. Mit dem Freigabe-Passwort übertragen. Richtlinien und Aliase sind zusammen auf Probe und gehen zusammen zurück.

Die Firewalls hängen danach nicht aneinander. **Neu abgleichen** holt den Vergleich noch einmal. Hast du auf der neuen Firewall etwas geändert, das vom
Main-Profil kam, wirst du vorher gefragt.

### Gemeinsame Listen (ab 1.12.0, Plugin ab 2.2.0)

Gemeinsam sind: gesperrte Adressen, gesperrte und erlaubte Webseiten, Bedrohungslisten und deren Ausnahmen. Richtlinien und Profile folgen später.
Eigene, Freunde & Familie und Kunden haben getrennte Listen.

1. Unter **Änderungen** ein **Freigabe-Passwort** festlegen (mindestens 10 Zeichen, nicht das der App).
2. Auf jeder Firewall unter **System › SC Manager** wählen, was der SC Manager darf: nur ansehen, vorschlagen oder übernehmen. Das geht nur dort.
3. Unter **Listen** eintragen, was überall gelten soll. Damit ändert sich noch nichts.
4. Unter **Änderungen** vergleichen. Jede Firewall rechnet selbst aus, was sich bei ihr ändern würde und was dort nicht geht.
5. Mit dem Freigabe-Passwort auf der ersten Firewall übernehmen, danach auf den übrigen.

- Nach einer Änderung muss die Firewall den SC Manager auf einer neuen Verbindung erreichen, und alle Dienste müssen laufen. Sonst nimmt sie die
  Änderung nach 5 Minuten von selbst zurück. Die übrigen warten dann.
- Einträge, die jemand auf der Firewall selbst angelegt hat, bleiben. In der App stehen sie als „nur hier“.
- Zurücknehmen geht einen Tag lang, in der App und auf der Firewall. Frühere Stände stehen unter „Änderungen“.
- Eigene Adressen im Heimnetz und die Adressen des SC Managers, des Tunnels, der Gateways und der DNS-Server lassen sich nicht sperren.
- Jeder Auftrag ist unterschrieben (Ed25519). Der Schlüssel dafür liegt mit dem Freigabe-Passwort verschlüsselt in `/data/fleet/lists.json`. Ist das
  Passwort vergessen, legst du ein neues fest. Dann muss jede Firewall auf ihrer Seite noch einmal zustimmen.
- Im Cluster bekommt jedes Gerät die Änderung einzeln. Sperren und Weblisten gleicht der Cluster nicht ab.

### Einzelne Regeln und Objekte (ab 1.18.0, Plugin ab 2.2.0)

Unter **Verwalten › Regeln** und **Verwalten › Objekte** wählst du eine Firewall und siehst, was dort gilt. Du legst Regeln, Aliase, Adressen und
Dienste an, änderst, verschiebst oder löschst sie. Eine Änderung kann auch für andere Firewalls gelten: Zonen, Interfaces und Objekte werden dort nach
ihrem Namen gesucht. Was dort anders ist, fragt der SC Manager, bevor er etwas überträgt.

1. Ändern. Alles landet im Entwurf, auf den Firewalls gilt noch nichts davon.
2. **Prüfen und übertragen** zeigt je Firewall, wie es bisher war und wie es wird. Jede Firewall prüft ihren Teil selbst.
3. Mit dem Freigabe-Passwort auf die erste Firewall übertragen. Bekommt sie danach keine Verbindung oder steht ein Dienst, nimmt sie alles nach
   5 Minuten von selbst zurück. Die übrigen folgen erst, wenn du es sagst.

Hat jemand inzwischen direkt auf der Firewall etwas geändert, stehen beide Stände nebeneinander und du entscheidest. Nur dort zu ändern sind Gruppen
von Adressen, Aliase für Ports und Benutzergruppen und Listen mit Zugangsdaten.

### Alle Bereiche (ab 1.18.0, Plugin ab 2.3.0)

Unter **Verwalten › Alle Bereiche** stehen die Seiten von SC Deck und OPNsense, die sich von hier ändern lassen, zum Beispiel VLANs und Schnittstellen.
Felder und Auswahl kommen von der jeweiligen Firewall und passen damit zu ihrer Fassung von OPNsense.

- **Erlauben:** auf der Firewall unter System › SC Manager. „Angepasst“ legt jeden Bereich einzeln fest. „Vollständig verwaltet“ erlaubt alles, auch
  Bereiche, die spätere Fassungen dazubekommen.
- **Übertragen:** wie bei den Regeln, mit Entwurf, Prüfung und Freigabe-Passwort. Findet die Firewall den SC Manager danach nicht mehr, stellt sie den
  alten Stand nach 5 Minuten von selbst wieder her.
- **Passwörter und Schlüssel** lassen sich neu setzen, aber nie ansehen.
- Aktionen wie „Dienst neu starten“ lassen sich nicht zurücknehmen. Das steht jeweils dabei.

### Wege zwischen Standorten (ab 1.17.0, Plugin ab 2.2.0)

**Verwalten › Zwischen Standorten**: Ein Gerät an einem Standort erreicht genau ein Gerät an einem anderen, auf einem Port. Beide Firewalls müssen über
denselben WireGuard-Tunnel verbunden sein und Änderungen annehmen. Tailscale und NetBird gehen dafür noch nicht.

- Der Absender ruft die Firewall in seinem eigenen Netz auf, unter dem Port, den der SC Manager anzeigt (6520 bis 6719). Darum dürfen beide Standorte dasselbe Netz benutzen.
- Freigegeben wird mit dem Freigabe-Passwort. Jede Firewall übernimmt ihren Teil auf Probe und nimmt ihn zurück, wenn sie danach den SC Manager nicht mehr erreicht.
- Auf jeder beteiligten Firewall steht der Weg unter **System › SC Manager** und lässt sich dort schließen. Er wird nicht von selbst wieder geöffnet.
- Wird die Firewall getrennt oder das Recht entzogen, schließen sich alle Wege dort.

### Eigene KI, auch an einem anderen Standort (ab 1.17.0)

**System › KI** (nur Inhaber): S.A.R.A.H. fragt dann zuerst das Modell, das du hier wählst. Das Modell der Firewall bleibt als Ersatz.

1. Auf dem Rechner mit der Grafikkarte Ollama installieren und im Netz erreichbar machen (`OLLAMA_HOST=0.0.0.0`). Ollama kennt keine Anmeldung: Lass auf dem Rechner nur die Firewall dort zu.
2. Modell laden, zum Beispiel `ollama pull qwen3.5:9b` bei 8 GB Grafikspeicher oder `ollama pull qwen3.5:4b` bei 6 GB. Nimm eine aktuelle Fassung von Ollama, ältere hielten sich bei diesen Modellen nicht an das verlangte Format.
3. Steht der Rechner an einem anderen Standort, unter **Zwischen Standorten** einen Weg vom SC Manager zu ihm anlegen (Port 11434) und freigeben.
4. Unter **System › KI** den Weg und das Modell wählen. Der SC Manager stellt eine Probefrage und nimmt nur ein Modell, das brauchbar antwortet.

Unter **Ersatz** wählst du ein zweites Modell. Für Firewalls auf „über den SC Manager“ springt es ein, wenn das erste nicht antwortet.

**Zwei Modelle für die Fälle** (ab 1.21.0): Unter „Kleines Modell dazu wählen“ nimmst du ein kleineres Modell für die erste Sichtung, zum Beispiel
`qwen3.5:4b` zu `qwen3.5:9b`. Das große sieht sich einen Fall nur an, wenn sein Wert ab 41 liegt oder das kleine einen Verdacht hat. Beide laufen nacheinander.
Laufen sie auf demselben Rechner, wird jedes nach seiner Antwort entladen. Hat der Rechner genug Speicher, schalte „Beide Modelle im Speicher lassen“ ein.
Antwortet das kleine nicht brauchbar, übernimmt das große. Ohne zweites Modell macht das erste beides.

„Modelle vergleichen“ stellt mehreren Modellen dieselben fünf erfundenen Lagen und zählt, wie oft Format, Einschätzung, Fakten und Sprache stimmen.

### S.A.R.A.H. für alle Firewalls (ab 1.18.0, Plugin ab 2.3.0)

1. Unter **System › KI** ein Modell wählen.
2. Unter **System › S.A.R.A.H.** (nur Inhaber) festlegen, was sie darf und wann sie nachsieht, und mit dem Freigabe-Passwort freigeben.
3. Auf jeder Firewall unter **S.A.R.A.H. › Modell und Zugang** oder im Assistenten „über den SC Manager“ wählen. Das geht nur dort, nicht von hier aus.

- Auf der Firewall steht danach „Zentral verwaltet“. Ihre eigene Einrichtung ruht und kommt zurück, sobald du dort wieder „Eigene Einrichtung“ wählst.
- Die Firewall fragt über ihre bestehende Verbindung (Port 6515). Fragen stehen nur im Arbeitsspeicher. Eine Firewall kommt nach der anderen dran, wer an einer Seite wartet, zuerst.
- Firewalls von Freunden, Familie und Kunden werden erst bedient, wenn du sie hier einschaltest.
- Die Firewall prüft jede Einstellung und jede Aktion selbst. Geschützte Geräte legst du je Firewall fest.
- Zum Handeln braucht sie den Zugang, den du auf der Firewall einrichtest. Er verlässt sie nie.
- Ist der SC Manager weg, fällt die Analyse aus. Regeln, Wächter und laufende Schutzaktionen arbeiten weiter.

### Fälle von S.A.R.A.H. (ab 1.20.0)

Ab Werk aus. **System › S.A.R.A.H. › Fälle** (nur Inhaber). Der SC Manager sieht alle zehn Minuten in die Protokolle, die er ohnehin hat, und fasst zusammen, was zum selben Gerät gehört.

- **Was ein Fall wird:** Alarme von Suricata, Virenfunde und Geräte, die auf sehr viele gesperrte Ziele oder Ports laufen. Nicht jede Verbindung. Der Wert eines Falls kommt aus festen Regeln, nicht vom Modell.
- **Welche Firewalls:** nur solche, die S.A.R.A.H. „über den SC Manager“ gewählt haben und ihre Protokolle hierher schicken. Beides wird auf der Firewall entschieden.
- **Modell:** das unter System › KI. Firewalls gehen vor, höchstens zwölf eigene Fragen in der Stunde. Adressen werden so verschleiert, wie es bei S.A.R.A.H. eingestellt ist.
- **Meldungen:** nur für eigene Firewalls, eine je Gerät und Tag, nicht wenn dort schon ein Vorfall offen ist. Es gelten der Schalter für Vorfälle und die Ruhezeit.
- **Öffentliche Listen:** eigener Schalter, ab Werk aus. Geladen werden ganze Dateien von `raw.githubusercontent.com` (KEV, ATT&CK), `epss.empiricalsecurity.com` und, nur einzeln eingeschaltet, `nvd.nist.gov`. Aus deinem Netz steht nichts in der Anfrage.
- **Aufbewahrung:** 30 Tage in `/data/analyzer/engine.duckdb`. Wird eine Firewall entfernt, sind ihre Fälle und Notizen weg.
- Sie führt nichts aus. Der Code hat keinen Weg zu einer Firewall.

## 6. Sicherheit

Über den SC Manager lassen sich Firewalls ändern, deshalb ist seine Oberfläche das Ziel. Darum:

- Passwort (mindestens 8 Zeichen, gehasht, **5 Fehlversuche sperren eine Minute, dann doppelt so lang**). Ohne Passwort startet der Container nicht.
- Sitzungs-Cookie `HttpOnly`, `SameSite=Strict`, auf https `Secure`; jede Änderung braucht einen Header, den eine fremde Webseite nicht senden kann.
- **Kein Weiterleiter:** nur die feste Liste (`analyze`, `task`, `tasks`, `inv`, `invnow`, `do`, `dismiss`, `release`, `noaus`), jeweils mit denselben Eingabeprüfungen wie die Firewall.
- Eine Aktion auf einer verbundenen Firewall ist mit deinem Freigabe-Passwort unterschrieben: nur für diese Firewall, nur einmal und nur zwei Minuten gültig. Die Firewall prüft das selbst. Wer nur die Anmeldung oder die Dateien des Containers hat, kann nichts auslösen.
- Ein Push-Abo darf nur auf bekannte Push-Dienste zeigen (keine internen Adressen).
- Zertifikat der Firewall gemerkt; bei Abweichung wird nichts gesendet.
- Strenge Sicherheitsrichtlinie (CSP, keine fremden Ressourcen, kein Inline-Skript), der Text von Firewall und Sprachmodell wird nie als HTML ausgewertet.
- Der Container läuft ohne Root, nur `/data` ist beschreibbar. Dort liegen Zertifikat-Fingerabdruck, Push-Geräte, Einstellungen und der Push-Schlüssel (alle Rechte 600) sowie die Protokolle (Ordner mit Rechten 700), **nicht** der Firewall-Schlüssel.
- Tipp: Stelle zusätzlich Authentik/Forward-Auth davor, wenn du sie von außen erreichbar machst.

## 7. Fehlersuche

| Meldung | Ursache |
|---|---|
| „Die Firewall lehnt den Zugang ab“ | Schlüssel/Geheimnis falsch, oder dem Benutzer fehlt „DECK: S.A.R.A.H. (Apps)“. |
| „Die Schnittstelle gibt es dort nicht“ | Plugin os-scdeck fehlt oder ist älter als 0.17; Adresse prüfen. |
| „Das Zertifikat der Firewall hat sich geändert“ | Hast du es erneuert? Dann *System › Verbindung › Zertifikat erneut bestätigen*. Wenn nicht: nicht bestätigen und nachforschen. |
| „Keine Verbindung zur Firewall“ | Netz/Firewall-Regel zwischen Docker-Host und Web-Oberfläche. |
| Push kommt nicht an | Läuft die App über https? Erlaubnis gegeben? *Test* gedrückt? Auf Android: Akku-Optimierung für den Browser/die App ausschalten. Auf iPhone: erst zum Home-Bildschirm hinzufügen. |
| „Zu viele Versuche“ | Passwort 5× falsch; warte die genannte Zeit. |

## 8. Entwicklung und Tests

```
python -m venv .venv && .venv/bin/pip install -r requirements.txt -c constraints.txt pytest pyyaml
.venv/bin/python -m pytest -q tests/                 # Server, Firewall-Client, Meldungslogik, Zustellung
.venv/bin/python tests/smoke.py                      # startet wie der Container (python -m app)
python tools/make_icons.py                           # nur nach Änderungen am Kern-Symbol (Playwright)
.venv/bin/python tests/devserver.py &                # dann: python tests/e2e.py <Protokolldatei>   (Browser-Test, Playwright)
```

Im DECK-Repository läuft die Reihe mit `python test/run_all.py --companion`; sie nimmt `SCDECK_COMPANION_PY` oder `~/sarah-venv` (WSL).

Geprüft: Empfang der Protokolle über TLS mit echter DuckDB (Absender-Prüfung, zu lange Zeilen, volle Warteschlange, Aufbewahrung nach Tagen und Größe), Vorfälle mit allen Eingabeprüfungen, Zertifikat-Merken und -Ablehnen gegen eine nachgebaute Firewall (echtes TLS), jede Eingabeprüfung, alle Meldungsfälle als reine Funktion, **echter Web Push mit VAPID, verschlüsselt und im Test wie vom Browser entschlüsselt**, die komplette Oberfläche in Chromium (Handy- und Desktop-Maße, Ausfälle, Offline-Start, Zertifikatswechsel, Skript-Einschleusung durch Modelltext).

## 9. Grenzen

- **Die Tests laufen gegen eine nachgebaute Firewall und nachgebaute Push-Dienste**, nicht gegen eine echte Firewall und nicht auf einem echten Handy. Ob eine Nachricht bei deinem Gerät ankommt, zeigt erst der Knopf *Test*.
- Geprüft ist das Image mit buildah aus demselben Dockerfile (Bau, Start, Selbsttest), nicht mit Docker. Das übernimmt erst der Lauf auf GitHub, der vor dem Bau alle Tests ausführt.
- Einstellungen von S.A.R.A.H. änderst du hier nur für Firewalls, die „über den SC Manager“ gewählt haben. Bei allen anderen stellst du Rechte und Modus auf der Firewall ein.
- Gerätenamen zeigt die App nur für Adressen, die in Vorschlägen, Protokoll oder der Untersuchungs-Warteschlange vorkommen (die Firewall liefert sie mit, ab Plugin 0.31); der App-Zugang ist bewusst auf die S.A.R.A.H.-Schnittstelle begrenzt und liest keine Geräteliste. Ohne Namen steht die Adresse da.
