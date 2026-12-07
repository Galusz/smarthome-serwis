# Prywatność / Privacy – SmartHome Serwis Opieka

*Wersja robocza do weryfikacji prawnej (SPEC 4.10: konsultacja prawna). Draft pending legal review.*

## Polski

**Administrator i cel.** Integracja przekazuje Twojemu instalatorowi informacje techniczne o tym systemie Home Assistant,
żeby mógł reagować na awarie. Instalator jest odbiorcą danych na podstawie Twojej zgody wyrażonej w kreatorze integracji.

**Szyfrowanie.** Migawki stanu i alerty są szyfrowane w Twoim Home Assistant kluczami urządzeń zespołu instalatora
(X25519, ChaCha20-Poly1305) i podpisywane kluczem tego systemu (Ed25519). Serwer pośredniczący (relay) przechowuje tylko
zaszyfrowane dane: ostatnią migawkę i alerty z ostatnich 14 dni.

**Co widzi serwer (metadane):** identyfikatory losowe (`agent_id`, `team_id`), czasy i rozmiary (dopełnione) wiadomości, status
online/offline z historią 35 dni, priorytet powiadomienia, wersje agenta i HA, typ instalacji, flagę pauzy, kartę opieki
(dane firmy instalatora, poziom opieki, termin, losowe identyfikatory urządzeń krytycznych). Serwer **nie zapisuje adresów IP**.

**Czego nie zbieramy nigdy:** historii stanów, osób i lokalizacji (`person.*`, `device_tracker.*`, `zone`), kamer, mediów,
atrybutów encji poza wymienionymi w specyfikacji, tokenów, użytkowników, treści `configuration.yaml`. Z logów wysyłamy
wyłącznie szablony komunikatów (bez parametrów i bez śladów stosu), dodatkowo oczyszczane z adresów, haseł i identyfikatorów.

**Twoje prawa.** Pauza (przełącznik *Udostępnianie*), odłączenie instalatora w opcjach albo usunięcie integracji – serwer usuwa
wtedy migawkę i skrzynkę tego domu. Pobierz diagnostykę, aby zobaczyć dokładnie ostatnio wysłane dane.

**Ryzyko świadomie przyjęte:** klucze integracji są w `.storage` i trafiają do kopii zapasowych HA. Kto ma kopię, może podszyć się
pod ten system wobec instalatora. Jeśli kopia wyciekła, usuń i dodaj integrację ponownie (nowe klucze, nowy kod bezpieczeństwa).

## English

The integration sends technical information about this Home Assistant system to your installer, end-to-end encrypted for the
installer's team devices and signed by this system. The relay stores only ciphertext (latest snapshot, alerts for 14 days) and
the metadata listed above; it does not store IP addresses. No state history, people, locations, cameras, media, tokens, users or
configuration contents are ever collected; logs are reduced to message templates without parameters or tracebacks and
sanitized. You can pause sharing, disconnect the installer or delete the integration at any time; diagnostics show the exact
last payload.
