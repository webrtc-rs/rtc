# План: DTLS 1.3 в rtc-dtls (порт pion/dtls v4)

> 2026-12-16. Принцип: **e2e-инфраструктура строится первой** — каждая фаза
> имплементации гейтится на прохождение e2e/интероп-тестов, а не на
> «скодилось». Референс: pion/dtls v4.0.3 (DTLS 1.3 включён по умолчанию
> с rc.8, MIT, та же архитектурная линейка — но v4 реструктуризирован:
> clienthello/negotiation/handshakewire/recordwire/rrc/ech — это перенос
> подсистем, не дельта-патч).

## Базовая линия и архитектура

- Стартовая точка: rtc-dtls 0.21.4 (DTLS 1.2 — полётная машина flight0-6,
  Endpoint Sans-I/O, Carrier-режим ретрансмитов, rustls 0.23.27 как
  крипто-провайдер верификации, aws-lc-rs/ring бэкенды rtc-crypto).
- Двойной стек: 1.2 остаётся как есть; 1.3 добавляется как отдельная машина,
  выбираемая по supported_versions в ClientHello (downgrade protection:
  случайные legacy_session_id байты при ответе 1.2 на 1.3-приветствие —
  RFC 9147 §5.5).
- 0-RTT/early data, ECH, PSK-вне-сертификатов, CID-ренеготиация — **вне
  скоупа первой фазы** (фиксируются как follow-up).

## Фаза 0 (недели 1-2): E2E-инфраструктура — до кода протокола

Цель: harness, который умеет тестировать rtc-dtls против реальных DTLS
реализаций и сам с собой, с сравнением на всех уровнях. Работает против
текущей 1.2-реализации сразу (пиннит базовую линию 1.2), потом те же тесты
гейтят 1.3.

Артефакты:

1. **dtls-cli / dtls-srv** — минимальные бинарники над публичным API rtc-dtls
   (dial/listen + exporter + keylog). Работают для 1.2 с первого дня
   (регрессионная база), для 1.3 — по мере готовности.
2. **Интероп-пиры — УСЫНОВИТЬ pion/dtls-interop**: у pion есть выделенный
   e2e-репозиторий (pion/dtls-interop, CI-workflow interop.yaml гоняет его
   на каждый PR/push) с матрицей раннеров boringssl / wolfssl / openssl3 /
   openssl4 / pion-v3 / pion-v4 / mbedtls / anvil. Наши dtls-cli/dtls-srv
   упаковываются в docker-образ и подключаются раннером `rtc-rust` (контракт
   раннера — по action.yml dtls-interop). DTLS 1.3 уже в матрице (v4
   включён по умолчанию). gnutls в матрице отсутствует; libwebrtc с field
   trial `WebRTC-Dtls13` — финальный клиентский тест вне suite.
3. **Сверка ключей**: экспорт keying material (RFC 5705 exporter / SRTP keys
   по RFC 9147 §5.6) на обеих сторонах — **побайтовое сравнение**. Ловит
   любые ошибки key schedule мгновенно, до анализа трафика.
4. **Захват транскриптов**: дамп handshake-сообщений обеих сторон
   (типы/порядок/размеры) + дифф.
5. **Инъекция условий сети**: дроп/дубли/переупорядочивание/фрагментация
   (обёртка над UDP-сокетом с правилами) — сценарии плохой сети из бэклога
   p2p-звонков применимы 1:1.
6. **CI**: раннер rtc-rust в форке dtls-interop + локальная матрица на
   каждый коммит ветки (плюс инъекция сети и exporter-сверка — этого в
   pion-матрице нет, добираем по нашему репо).

**Гейт фазы 0**: harness зелёный на текущей 1.2 со всеми пирами → базовая
линия зафиксирована, тесты определены как контракт «готово».

## Фаза 1 (недели 3-4): Record layer 1.3 (RFC 9147 §4)

- unified header parse/marshal (включая optional length, CID-присутствие);
- шифрование номера записи (record number key из key schedule);
- обработка plaintext-записей с отсутствующей длиной;
- wire-совместимость с legacy-версионными полями;
- **тесты**: RFC-векторы, roundtrip, интероп с OpenSSL на «грязных» записях,
  фаззинг парсера (cargo-fuzz; conn-парсеры 0.21.x уже имели fuzz-историю).

**Гейт**: record layer 1.3 кодирует/декодирует против OpenSSL 3.2 байт-в-байт
(на сиротских записях без handshake — неэкспортируемо, но wire-формат
проверяем).

## Фаза 2 (недели 5-6): Key schedule (RFC 8446 §7.1 + 9147)

- HKDF-Extract/Expand/ExpandLabel; лестница early/handshake/master secrets;
- traffic keys (client/server, app/early), exporter, key update;
- **носитель**: новый HKDF-сёрфейс в rtc-crypto (aws-lc/ring имеют HKDF
  нативно) или RustCrypto `hkdf`-крейт — оба пути открыты;
- **тесты**: векторы RFC 8448 (полный handshake-дамп с ключами на каждом
  шаге) — побайтово.

**Гейт**: лестница из векторов RFC 8448 байт-в-байт; exporter совпадает с
rustls/quic-выводом на том же handshake.

## Фаза 3 (недели 7-10): Handshake-сообщения и wire-форматы

- supported_versions, key_share (X25519/P-256 — p256-крейт/x25519-dalek или
  aws-lc), signature_algorithms, cookie (HRR), encrypted_extensions,
  certificate/certificate_verify/finished (портируются из pion v4
  `clienthello`/`negotiation`/`handshakewire` пакетов);
- transcript hash (SHA-256/384) поверх handshake-сообщений;
- **тесты**: marshal/unmarshal векторы, negative-парсинг, HRR-петля.

**Гейт**: сообщения кодируются/декодируются против OpenSSL-транскрипта.

## Фаза 4 (недели 11-14): Handshake-машина 1.3 + ACK

- порт pion v4 flight-хендлеров 1.3 (клиент: CH→SH→EE/Cert/CV/FIN→FIN;
  сервер: SH→EE/Cert/CV/FIN→FIN; HRR-ветка) на Endpoint rtc-dtls;
- **ACK-driven ретрансмит** — главное архитектурное расхождение с 1.2:
  ACK-сообщения вместо чисто таймерных повторов; интеграция с
  Carrier/Timer-моделью 0.21.4 (Carrier уже умеет «ретрансмит чужой»);
- transcript-хеш в Finished; record number keys из key schedule;
- клиентская и серверная роли.

**Гейт (первый сквозной 1.3)**: полный 1.3-handshake rtc-dtls ↔ OpenSSL 3.2
обеих ролей, ключи exporter побайтово совпадают, ACK-семантика при дропе
пакета (ретрансмит после ACK-ожидания) — в harness из фазы 0.

## Фаза 5 (недели 15-16): Версия-неготиация + SRTP

- supported_versions в ClientHello сервера (1.2/1.3 dual stack, downgrade
  protection), выбор машины per handshake;
- use_srtp в 1.3 (RFC 9147 §5.6 — тот же extension, наши профили GCM/SHA1_80)
  + экспорт SRTP ключей через 1.3-exporter;
- **тесты**: dual-stack матрица (клиент 1.2 ↔ сервер dual, клиент 1.3 ↔
  сервер dual, downgrade-защита), SRTP-ключи совпадают на обеих сторонах.

**Гейт**: dual-stack прозрачен для верхних слоёв (Context API не меняется).

## Фаза 6 (недели 17+): Полнота e2e — «полное тестирование»

1. **Интероп-матрица** (каждая ячейка — автотест в CI): {rtc-dtls 1.3, OpenSSL,
   BoringSSL, pion v4, wolfSSL} × {client, server} × {GCM-128, GCM-256,
   CHACHA20} × {client-auth on/off} × {HRR on/off} × {fragmentation, loss,
   reorder, dup}.
2. **mgwrs-уровень e2e**: шлюз с mgwrs-1.3 ↔ реальный клиент с field trial
   `WebRTC-Dtls13` (MAX) ↔ полный SRTP-релей звонка (тот же e2e-стенд, что
   для звонков: обе ноги, медиа туда-обратно, причины закрытия).
3. **Фаззинг**: cargo-fuzz на record layer 1.3 и handshake-парсерах
   (SMACK-класс: битые заголовки, fragment-атаки, nonce-переиспользование).
4. **Negative-сеты**: replay окна, downgrade-атаки (1.3-клиент против 1.2-only
   сервера и наоборот), HRR-петли, KeyUpdate до/после FIN.
5. **Долгоживущие**: KeyUpdate (опционально фаза 7), мобильность/CID (фаза 8).

## Фаза 7+ (после первого прод-кандидата)

- KeyUpdate (обновление traffic keys без ре-хендшейка);
- 0-RTT early data (RFC 9147 §4.2.1 — с replay-семантикой);
- PSK/resumption (для reconnect-звонков — ускорение установки);
- CID + CID-ренеготиация (мобильность);
- ECH (pion v4 имеет пакет ech — изолированно).

## Оценка: 4-5 месяцев senior (крипто/протокол бэкграунд) до прод-кандидата
## (фазы 0-6), фазы 7+ — отдельные фоллоу-апы. С AI-ассистентом на
## boilerplate/порт pion-кода — те же сроки: доминируют интероп и ревью.

## Риски

1. Криптопротокол: цена ошибки — уязвимость. Векторы + интероп + фаззинг
   обязательны, security review извне — до прод-раскатки.
2. pion v4 реструктуризирован — порт подсистем, не дельта-патч (см. шапку).
3. Dual-stack: регрессии 1.2 недопустимы — baseline-тесты фазы 0 гейтят
   каждый мердж.
4. Интероп-пиры на CI: docker-образы с pinned версиями OpenSSL/BoringSSL —
   завести рано, они же детерминируют «готово».

## Связанное

- srtp-миграция (feat/srtp-encrypt-in-place) — независимая, но после 1.3
  экспорт SRTP ключей для обоих профилей делается один раз.
- mgwrs-интеграция — минимальная: Context API не меняется, конфиг
  max/min-version.
