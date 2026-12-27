# Реєстрація та вхід

Алгоритм відповідає [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238): HMAC-SHA-1, 6 цифр, крок 30 секунд, вікно попереднього/поточного/наступного кроку. На кожного користувача генерується випадковий 160-бітний seed. Seed і записані ідемпотентні відповіді зашифровані AES-256-GCM із випадковим nonce та прив'язкою AAD до власника/операції. Відбиток запиту використовує HMAC-SHA-256 із похідним ключем, тому записаний відбиток proof не дає перевіряти всі шість цифр без ключа сервісу.

## Enrollment

1. Довірений workload викликає `BeginTotpEnrollment(idempotency_key, user_id, account_name)`. MFA перевіряє через Auth, що identity має стан `PENDING_ACTIVATION` або `ACTIVE`. Повертає `enrollment_id`, Base32 secret, URI для authenticator app, `expires_at` через 10 хвилин.
2. Bootstrap material доставляється клієнту довіреним workflow. Публічного HTTP enrollment API тут немає. Seed/URI/proof не повинні потрапляти в журнали, traces, метрики чи відкриті URL.
3. Workflow викликає `ConfirmTotpEnrollment(idempotency_key, user_id, enrollment_id, proof)`. Тільки правильний proof створює активний фактор. Enrollment допускає 5 невдалих перевірок, не приймає proof на межі або після TTL. `active=false` означає невдале підтвердження, expired/exhausted або використаний enrollment; `active=true` для тієї самої key+payload повторює записаний успіх.

Повторний Begin із новим ключем для того самого account_name повертає поточний незавершений enrollment; інший account_name конфліктує. Після завершення активний фактор не замінюється іншими seed. Відновлення втраченої authenticator app та зміна фактора потребують окремої процедури перевірки особи, яка не входить до цього API.

Підтвердження enrollment споживає його timestep. Для першого входу використовується наступний невикористаний код. Це забороняє використати один і той самий proof для bootstrap та входу.

## Authentication challenge

Auth викликає `BeginAuthenticationChallenge` із user, authentication_attempt_id, `customer-login-mfa-v1` та expires_at своєї спроби. Приймається тільки ACTIVE identity з підтвердженим фактором. Challenge діє до меншого з attempt TTL та 120 секунд; MFA не продовжує TTL Auth. Майбутній attempt TTL обмежений 10 хвилинами. Для одного user/attempt створюється один challenge, його термін не можна збільшити повторним Begin.

`VerifyAuthenticationChallenge` перевіряє всі прив'язки, TTL та proof. VERIFIED містить user/attempt/challenge, verified_at, valid_until (expires_at challenge), policy та TOTP factor; інші outcomes не містять assurance timestamps. Перевірений challenge одноразовий. Той самий timestep не можна використати для іншого challenge; рядок фактора та advisory lock користувача серіалізують паралельні спроби на всіх репліках. Успішний proof оновлює last_used_step і скидає failure counter.

Кожен challenge допускає 5 невдалих перевірок. 10 невдалих перевірок поспіль, включно з різними challenge, блокують фактор на 5 хвилин. Нова спроба під час lockout відхиляється. Після TTL перша невдала перевірка починає новий лічильник. Недопустимий формат proof повертає INVALID_ARGUMENT; клієнтський Auth також має окреме обмеження частоти запитів.

## Ідемпотентність, транзакції та аудит

Ключ прив'язаний до підтвердженого caller та RPC. Та сама key+payload повертає зашифрований записаний результат, включно з успіхом після транспортного таймауту; змінений payload повертає ALREADY_EXISTS. Результат, фактор/challenge та audit event записуються в одній локальній транзакції. Невдалі proof та вичерпані лічильники комітяться. Виклики Auth виконуються поза транзакціями та блокуваннями; непрацюючий Auth відхиляє операцію, зокрема повторний виклик.

Audit містить caller, user_id, назву операції, outcome та timestamp; не містить seed, proof чи URI. Шифрування потребує однакового ключа на всіх репліках; втрата ключа означає неможливість прочитати фактори. Операційна ротація ключів і політика архівації idempotency/audit ще потребують окремого runbook перед production.

Немає кешування статусу Auth чи TOTP state. Відкликання identity застосовується наступним RPC; авторизація, уже перевірена паралельно зі зміною стану, не є розподіленою транзакцією.
