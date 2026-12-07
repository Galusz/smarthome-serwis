# SmartHome Serwis Opieka

[Polski](#polski) · [English](#english)

> Home Assistant jest znakiem towarowym Open Home Foundation. SmartHome Serwis jest niezależną aplikacją, niepowiązaną z Home Assistant ani Nabu Casa.
> Home Assistant is a trademark of the Open Home Foundation. SmartHome Serwis is an independent application, not affiliated with Home Assistant or Nabu Casa.

---

## Polski

Integracja dla Home Assistant, która pozwala Twojemu **instalatorowi** opiekować się systemem: dostaje on powiadomienia o awariach
(np. utracony koordynator Zigbee, pełny dysk, brak kopii zapasowej) i widzi stan techniczny domu w aplikacji
**SmartHome Serwis: Manager**. Połączenie jest **tylko wychodzące** i **szyfrowane end-to-end**: serwer pośredniczący nie widzi treści.

> SmartHome Serwis to monitoring techniczny w trybie *best effort*. **Nie jest systemem alarmowym** ani systemem ochrony mienia i nie gwarantuje dostarczenia powiadomień.

### Co widzi instalator

| Widzi | Nie widzi |
|---|---|
| wersje HA, systemu i dodatków, dostępne aktualizacje | kamer, mikrofonów, multimediów |
| stan kopii zapasowych, dysku, pamięci, bazy danych | historii włączania świateł i innych stanów |
| listę modeli urządzeń, niedostępne urządzenia, słabe baterie | lokalizacji, osób (`person.*`, `device_tracker.*`, `zone.*`) |
| naprawy (Repairs) i integracje w błędzie | haseł, tokenów, użytkowników, `configuration.yaml` |
| liczbę błędów w logach (poziom Pełny: oczyszczone szablony) | tego, kiedy jesteś w domu |

Poziom **Podstawowy** (domyślny) nie wysyła żadnych nazw urządzeń ani pomieszczeń. Poziom **Pełny** dodaje nazwy, tytuły integracji
i do 5 oczyszczonych szablonów błędów na integrację. Dokładnie to, co wysyłamy, pokazuje **diagnostyka**:
Ustawienia → Urządzenia i usługi → SmartHome Serwis Opieka → ⋮ → Pobierz diagnostykę. Szczegóły: [PRIVACY.md](PRIVACY.md).

### Instalacja

1. Zainstaluj [HACS](https://hacs.xyz/docs/use/), jeśli go nie masz.
2. Dodaj to repozytorium w HACS jednym kliknięciem:
   [![Otwórz w HACS](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=Galusz&repository=smarthome-serwis-opieka&category=integration)
   (albo HACS → ⋮ → Własne repozytoria → `https://github.com/Galusz/smarthome-serwis-opieka`, kategoria *Integracja*).
3. Pobierz **SmartHome Serwis Opieka** i uruchom ponownie Home Assistant:
   [![Uruchom ponownie](https://my.home-assistant.io/badges/server_controls.svg)](https://my.home-assistant.io/redirect/server_controls/)
4. Dodaj integrację:
   [![Dodaj integrację](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=smarthome_serwis)
5. Wybierz poziom udostępniania i potwierdź zgodę. HA pokaże **kod QR** i **6-cyfrowy kod**. Instalator skanuje go w aplikacji
   (Manager → Dodaj dom → Skanuj kod) albo wpisuje kod ręcznie, np. przez telefon.
6. **Porównaj kod bezpieczeństwa** (6 cyfr) na obu ekranach. Jeśli są różne, wybierz „Kody się różnią” – połączenie zostanie przerwane.
7. Gotowe: pojawi się urządzenie **Opieka serwisowa** z encjami „Instalator”, „Opieka do”, „Ostatnie sprawdzenie”,
   „Opis problemu”, „Zgłoś problem” i przełącznikiem „Udostępnianie”. Gotową kartę pulpitu znajdziesz w opcjach integracji.

### Co możesz zrobić jako klient

- **Pauza**: wyłącz przełącznik *Udostępnianie*. Instalator zobaczy „Wstrzymane przez klienta”, treść przestaje płynąć.
- **Zgłoś problem**: wpisz opis (maks. 200 znaków) i naciśnij *Zgłoś problem* albo użyj usługi `smarthome_serwis.zglos_problem` w automatyzacji.
- **Odłącz instalatora**: opcje integracji → *Odłącz instalatora* albo usuń integrację. Klucze w HA są kasowane od razu.
  Serwer usuwa dane, gdy dostanie podpisane „odłącz” (próba trwa do 5 s). Jeśli HA nie ma wtedy internetu, zobaczysz
  powiadomienie: wtedy dane na serwerze usuwa instalator (Manager → dom → Usuń dom).

### Wymagania i zasoby

- Home Assistant **2025.6** lub nowszy. HA OS i Supervised: pełne wsparcie. Container i Core: tryb *best effort*
  (bez danych Supervisora, oznaczone jako „brak danych”).
- Brak dodatkowych bibliotek: używamy tylko `cryptography` i `aiohttp` z rdzenia HA (kod QR generuje wbudowany koder).
- Budżet: < 30 MB RAM, < 1% CPU średnio, zapis tylko do `.storage` (najwyżej co 5 minut). Ruch ok. 0,5–1 MB na dobę.
- Pierwsze 10 minut po starcie HA to **karencja**: alerty nie są otwierane (poza dyskiem ≥ 97%). Przy parowaniu wszystkie istniejące
  problemy trafiają do „znanych problemów” i nie wywołują alertów, dopóki nie znikną i nie wrócą albo się nie pogorszą.

---

## English

A Home Assistant integration that lets your **installer** take care of your system (*SmartHome Serwis Care*): they get notified
about failures (lost Zigbee coordinator, full disk, missing backups…) and see the technical condition of your home in the
**SmartHome Serwis: Manager** app. The connection is **outbound only** and **end-to-end encrypted**: the relay server cannot read the content.

> SmartHome Serwis is best-effort technical monitoring. **It is not an alarm system** or a property protection system and does not guarantee delivery of notifications.

### What the installer sees

| Sees | Does not see |
|---|---|
| HA, OS and add-on versions, available updates | cameras, microphones, media |
| backup, disk, memory and database status | light switching history or any other state history |
| device models, unavailable devices, low batteries | location, people (`person.*`, `device_tracker.*`, `zone.*`) |
| repairs and integrations in an error state | passwords, tokens, users, `configuration.yaml` |
| log error counts (Full level: sanitized templates) | when you are at home |

The **Basic** level (default) sends no device or room names. **Full** adds names, integration titles and up to five sanitized error
templates per integration. Diagnostics show exactly what is sent: Settings → Devices & services → SmartHome Serwis Opieka → ⋮ →
Download diagnostics. Details: [PRIVACY.md](PRIVACY.md).

### Installation

1. Install [HACS](https://hacs.xyz/docs/use/) if you do not have it.
2. Add this repository to HACS:
   [![Open in HACS](https://my.home-assistant.io/badges/hacs_repository.svg)](https://my.home-assistant.io/redirect/hacs_repository/?owner=Galusz&repository=smarthome-serwis-opieka&category=integration)
   (or HACS → ⋮ → Custom repositories → `https://github.com/Galusz/smarthome-serwis-opieka`, category *Integration*).
3. Download **SmartHome Serwis Opieka** and restart Home Assistant:
   [![Restart](https://my.home-assistant.io/badges/server_controls.svg)](https://my.home-assistant.io/redirect/server_controls/)
4. Add the integration:
   [![Add integration](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=smarthome_serwis)
5. Choose the sharing level and confirm consent. HA shows a **QR code** and a **6-digit code**; the installer scans it in the app
   (Manager → Add home → Scan code) or types the code.
6. **Compare the 6-digit security code** on both screens. If they differ, choose "The codes differ" – pairing stops.
7. Done: a **"Opieka serwisowa"** (care) device appears with installer, care-until, last-check, problem-description,
   report-a-problem and sharing entities. A ready dashboard card is in the integration options.

### Client controls

- **Pause**: turn off the *Sharing* switch; the installer sees "Paused by the client" and no content is sent.
- **Report a problem**: type a description (max 200 characters) and press *Report a problem*, or call `smarthome_serwis.zglos_problem`.
- **Disconnect**: integration options → *Disconnect the installer*, or delete the integration. Keys are deleted and the relay removes stored data.

### Requirements

Home Assistant **2025.6+**. HA OS / Supervised fully supported; Container / Core best effort. No extra Python requirements
(only `cryptography` and `aiohttp` from HA core). Resource budget: < 30 MB RAM, < 1% CPU, writes only to `.storage` (at most every 5 min).

### Development

```bash
pip install pytest-homeassistant-custom-component
pytest -q                                  # 360+ tests: protocol vectors, fuzzing, MITM, redaction, config flow, runtime
python ../protocol/generate_vectors.py --check
```

The cryptographic protocol is documented byte by byte in [`../protocol/README.md`](../protocol/README.md); deviations from the
product specification are listed in [DEVIATIONS.md](DEVIATIONS.md).

License: MIT.
