host = Хост
    .description = Имя хоста или IP-адрес экземпляра Microsoft SQL Server.

port = Порт
    .description = TCP-порт экземпляра Microsoft SQL Server.

database = База данных
    .description = Имя целевой базы данных для сканирования.

username = Имя пользователя
    .description = Учётная запись SQL Server с правами только на чтение.

password = Пароль
    .description = Пароль учётной записи SQL Server.

schemas = Схемы
    .description = Необязательный список схем для включения. Если пусто, обнаруживаются все несистемные схемы.

include-tables = Включить таблицы
    .description = Необязательные glob-шаблоны имён schema.table для включения.

exclude-tables = Исключить таблицы
    .description = Необязательные glob-шаблоны имён schema.table для исключения.

batch-size = Размер пакета
    .description = Максимальное количество строк, получаемых за один пакет.

tls-mode = Режим TLS
    .description = Режим шифрования соединения: disable (NotSupported), prefer (On: шифрование сессии при поддержке TLS сервером) или require (Required).

ca-cert-pem = Пользовательский сертификат CA (PEM)
    .description = Необязательная цепочка корневых сертификатов CA в формате PEM для проверки TLS.

tls-insecure-skip-verify = Пропустить проверку сертификата TLS
    .description = Отключить проверку сертификата сервера TLS (небезопасно; только для тестовых сред).

connect-timeout-secs = Таймаут подключения (секунды)
    .description = Максимальное время ожидания установки соединения с БД в секундах.

query-timeout-secs = Таймаут запроса (секунды)
    .description = Максимальное время выполнения одного запроса чтения в секундах.
