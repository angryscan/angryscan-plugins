seed-urls = Начальные URL
    .description = Один или несколько HTTP(S) URL для сканирования (без встроенных учётных данных).

auth-mode = Режим аутентификации
    .description = Схема HTTP-аутентификации: none, basic или bearer.

username = Имя пользователя
    .description = Имя пользователя для HTTP Basic-аутентификации (при auth_mode = basic).

password = Пароль
    .description = Пароль для HTTP Basic-аутентификации (при auth_mode = basic).

bearer-token = Bearer-токен
    .description = Токен для HTTP Bearer-аутентификации (при auth_mode = bearer).

custom-headers = Пользовательские HTTP-заголовки
    .description = Необязательные дополнительные HTTP-заголовки для same-origin запросов (удаляются при cross-origin редиректах).

max-depth = Максимальная глубина обхода
    .description = Глубина обхода HTML-ссылок (0 — сканировать строго только seed_urls без переходов по ссылкам).

max-pages = Максимум страниц
    .description = Максимальное количество HTTP-ресурсов, посещаемых за один обход.

max-bytes-per-object = Максимум байт на объект
    .description = Максимальный размер одного сканируемого объекта в байтах (0 — без ограничений).

max-total-bytes = Максимум байт всего
    .description = Максимальный суммарный объём данных за один обход (0 — без ограничений).

rate-limit-rps = Ограничение скорости (запросов/сек)
    .description = Максимальное число HTTP-запросов в секунду при обходе (0 — без ограничений).

include-globs = Включить glob-шаблоны
    .description = Необязательные glob-шаблоны путей URL для включения.

exclude-globs = Исключить glob-шаблоны
    .description = Необязательные glob-шаблоны путей URL для исключения.

ca-cert-pem = Пользовательский сертификат CA (PEM)
    .description = Необязательная цепочка корневых сертификатов CA в формате PEM для проверки HTTPS.

tls-insecure-skip-verify = Пропустить проверку сертификата TLS
    .description = Отключить проверку сертификата сервера TLS (небезопасно; только для тестовых сред).

connect-timeout-secs = Таймаут подключения (секунды)
    .description = Максимальное время установки TCP/TLS-соединения в секундах.

request-timeout-secs = Таймаут запроса (секунды)
    .description = Максимальное время выполнения одного HTTP-запроса в секундах.
