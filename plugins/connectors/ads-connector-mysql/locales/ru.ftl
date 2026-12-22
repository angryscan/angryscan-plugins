host = Хост
    .description = Имя хоста или IP-адрес сервера MySQL или MariaDB.

port = Порт
    .description = TCP-порт сервера MySQL или MariaDB.

database = База данных
    .description = Имя целевой базы данных (схемы) для сканирования.

username = Имя пользователя
    .description = Учётная запись БД с правами только на чтение.

password = Пароль
    .description = Пароль учётной записи базы данных.

include-tables = Включить таблицы
    .description = Необязательные glob-шаблоны имён таблиц для включения.

exclude-tables = Исключить таблицы
    .description = Необязательные glob-шаблоны имён таблиц для исключения.

batch-size = Размер пакета
    .description = Максимальное количество строк, получаемых за один пакет.

tls-mode = Режим TLS
    .description = Режим шифрования соединения: disable, prefer (оппортунистический TLS) или require.

ca-cert-pem = Пользовательский сертификат CA (PEM)
    .description = Необязательная цепочка корневых сертификатов CA в формате PEM для проверки TLS.

tls-insecure-skip-verify = Пропустить проверку сертификата TLS
    .description = Отключить проверку сертификата сервера TLS (небезопасно; только для тестовых сред).

connect-timeout-secs = Таймаут подключения (секунды)
    .description = Максимальное время ожидания установки соединения с БД в секундах.

query-timeout-secs = Таймаут запроса (секунды)
    .description = Максимальное время выполнения одного запроса чтения в секундах.
