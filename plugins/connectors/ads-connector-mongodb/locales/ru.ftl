connection-uri = URI подключения
    .description = URI подключения к MongoDB (mongodb:// или mongodb+srv://). Учётные данные также можно задать отдельно через username/password.

username = Имя пользователя
    .description = Необязательное имя пользователя MongoDB с правами только на чтение, переопределяющее учётные данные URI.

password = Пароль
    .description = Необязательный пароль учётной записи MongoDB.

auth-source = База аутентификации
    .description = Необязательная база данных для аутентификации (например, admin).

databases = Базы данных
    .description = Необязательный список баз данных для включения. Если пусто, обнаруживаются все несистемные БД.

include-collections = Включить коллекции
    .description = Необязательные glob-шаблоны имён database.collection для включения.

exclude-collections = Исключить коллекции
    .description = Необязательные glob-шаблоны имён database.collection для исключения.

batch-size = Размер пакета
    .description = Максимальное количество документов, получаемых за один пакет.

tls-enabled = Включить TLS
    .description = Принудительно включить TLS, даже если он не указан в URI подключения (mongodb+srv включает TLS автоматически).

ca-cert-pem = Пользовательский сертификат CA (PEM)
    .description = Необязательная цепочка корневых сертификатов CA в формате PEM для проверки TLS.

tls-insecure-skip-verify = Пропустить проверку сертификата TLS
    .description = Отключить проверку сертификата сервера TLS (небезопасно; только для тестовых сред).

connect-timeout-secs = Таймаут подключения (секунды)
    .description = Максимальное время ожидания установки соединения с MongoDB в секундах.

query-timeout-secs = Таймаут запроса (секунды)
    .description = Максимальное время выполнения одной операции чтения в секундах.
