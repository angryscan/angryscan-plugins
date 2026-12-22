bucket = Бакет
    .description = Имя целевого S3-бакета.

region = Регион
    .description = Регион AWS для подписи запросов SigV4.

endpoint = URL эндпоинта
    .description = Необязательный пользовательский URL S3-совместимого эндпоинта (например, https://minio.internal:9000).

access-key-id = Идентификатор ключа доступа
    .description = Идентификатор ключа доступа AWS или S3-совместимого хранилища.

secret-access-key = Секретный ключ доступа
    .description = Секретный ключ доступа AWS или S3-совместимого хранилища.

session-token = Токен сессии STS
    .description = Необязательный временный токен сессии AWS STS.

prefix = Префикс ключей
    .description = Необязательный префикс ключей объектов для ограничения области обхода.

addressing-style = Стиль адресации
    .description = Стиль адресации бакета: path-style или virtual-hosted-style.

include-globs = Включить glob-шаблоны
    .description = Необязательные glob-шаблоны ключей объектов для включения.

exclude-globs = Исключить glob-шаблоны
    .description = Необязательные glob-шаблоны ключей объектов для исключения.

max-file-size-bytes = Максимальный размер объекта (байты)
    .description = Пропускать объекты больше указанного размера в байтах (0 — без ограничений).

ca-cert-pem = Пользовательский сертификат CA (PEM)
    .description = Необязательная цепочка корневых сертификатов CA в формате PEM для проверки HTTPS.

tls-insecure-skip-verify = Пропустить проверку сертификата TLS
    .description = Отключить проверку сертификата сервера TLS (небезопасно; только для тестовых сред).

timeout-secs = Таймаут запроса (секунды)
    .description = Максимальное время выполнения одного HTTP-запроса к S3 в секундах.
