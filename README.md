# OBS MFA Service

Сервіс реєстрації TOTP-фактора та перевірки MFA для входу клієнта. Java 25, Spring Boot 4.0.11, Spring JDBC, Flyway/PostgreSQL 18, Spring Security та gRPC з обов'язковим mTLS. `api` публікує `ua.obs:obs-mfa-api:0.1.0-SNAPSHOT`, `app` містить runtime.

`AuthenticationChallengeService` підтримує узгоджену з Auth політику `customer-login-mfa-v1`. `FactorAdministrationService` дає довіреному onboarding workflow змогу зареєструвати фактор без доступу до БД. `SigningConfirmationService` підтверджує підпис платежу кодом з того самого автентифікатора. SMS та скидання/відновлення фактора потребують окремих протоколів.

## Перевірка

Для запуску потрібен SunJSSE з `X25519MLKEM768` (перевірено на Temurin 25.0.5.1). [Спільна політика TLS 1.3](../obs-tls/README.md) забороняє класичний обмін ключами. Перед прямим викликом Maven виконайте `mvn -f ../obs-tls/pom.xml install`.

Потрібні Java 25, Maven та Docker:

```bash
bash scripts/verify.sh
```

Скрипт встановлює лише API сусіднього Auth, запускає тестування на реальному PostgreSQL 18 та gRPC mTLS і збирає executable JAR. Сервіс не читає БД Auth: статус identity отримує через `GetIdentityStatus` із deadline 1500 ms.

## Запуск

```bash
docker compose up -d
SPRING_PROFILES_ACTIVE=dev java -jar app/target/obs-mfa-app-0.1.0-SNAPSHOT.jar
```

Обов'язкові змінні:

| Змінна | Значення |
|---|---|
| `MFA_DB_URL` | JDBC URL власної БД, наприклад `jdbc:postgresql://localhost:5437/obs_mfa` |
| `MFA_DB_USERNAME`, `MFA_DB_PASSWORD` | Окремі облікові дані БД |
| `MFA_SEED_KEY` | Base64 32 випадкових байтів для AES-256-GCM; не зберігати у Git |
| `MFA_TLS_CERTIFICATE`, `MFA_TLS_PRIVATE_KEY`, `MFA_TLS_CA` | PEM workload-сертифікат, ключ, довірений CA |
| `MFA_AUTH_CALLERS` | Точні SPIFFE URI Auth, розділені комами |
| `MFA_ADMINISTRATORS` | Точні SPIFFE URI довіреного enrollment workflow, розділені комами |

`MFA_AUTH_ADDRESS` за замовчуванням `obs-auth-service:9090`, `MFA_ANTI_FRAUD_ADDRESS` — `obs-anti-fraud-service:9096`, `MFA_GRPC_PORT=9095`, `MFA_HTTP_PORT=8085`. Workload MFA потрібно додати до `AUTH_IDENTITY_READERS`. DNS SAN сертифіката Auth має відповідати адресу каналу. Auth та enrollment allowlists не можуть перетинатися; порожні списки означають відмову в доступі. HTTP відкриває лише `/actuator/health`, `/actuator/health/liveness`, `/actuator/health/readiness`.

Підтвердження нового TOTP-фактора записує подію `SECOND_FACTOR_ENROLLED` у `mfa.risk_event_outbox` у тій самій транзакції. `RiskEventDispatcher` доставляє її в antifraud (`SecurityEventService`) щонайменше один раз, з експоненційним backoff; відхилені запити паркуються як failed. Новий фактор, після якого йде перший платіж новому отримувачу, — ознака захоплення облікового запису. Workload MFA потрібно додати до `FRAUD_EVENT_SOURCES`. `MFA_RISK_EVENTS_DISPATCH_ENABLED` і `MFA_RISK_EVENTS_DISPATCH_INTERVAL` керують доставкою.

Docker image збирається з каталогу `banking`: `docker build -f obs-mfa-service/Dockerfile -t obs-mfa-service .`.

Контракти та обмеження: [docs/mfa-flow.md](docs/mfa-flow.md).


Транзакційний аудит, події, outbox та Kafka relay: [docs/audit.md](docs/audit.md).

## Код підпису

`ConfirmSigning` викликає лише eSign (`MFA_SIGNING_CALLERS`, окремо від Auth і адміністраторів). Запит прив'язаний до користувача, компанії, сесії матриці, групи й хешу підготовленого підпису.

1. Код перевіряється за тим самим фактором, що й вхід. Використаний крок і лічильник помилок спільні: код діє один раз, а десять помилок поспіль блокують фактор на 5 хвилин.
2. Прийнятий код зберігається як підтвердження на 120 секунд, але не довше за сесію. Сам код не зберігається.
3. MFA викликає `RecordOtpVerification` матриці (`MFA_SIGNATURE_MATRIX_ADDRESS`) і лише тоді відповідає `CONFIRMED`. Після `UNAVAILABLE` повтор того самого запиту завершує передачу без нового коду.

Код підтверджує володіння автентифікатором, але застосунок не показує суму й отримувача. Їх користувач бачить і підписує в eSign.

`ConfirmSignings` підтверджує одним кодом до 50 підписів однієї дії. Код використовується один раз на всі, а кожен підпис отримує власне підтвердження. Якщо матриця вже не приймає окремий підпис, він має `refused=true`, решта діє. Повтор має містити той самий список у тому самому порядку.
