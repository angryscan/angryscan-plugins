host = Хост
    .description = Имя хоста или IP-адрес HTTP(S)-сервера ClickHouse.

port = Порт
    .description = HTTP(S)-порт сервера ClickHouse (обычно 8123 для HTTP или 8443 для HTTPS).

scheme = Протокол транспорта
    .description = Протокол HTTP или HTTPS для интерфейса ClickHouse.

username = Имя пользователя
    .description = Учётная запись ClickHouse с правами только на чтение.

password = Пароль
    .description = Пароль учётной записи ClickHouse.

databases = Базы данных
    .description = Необязательный список баз данных для включения. Если пусто, обнаруживаются все несистемные БД.

include-tables = Включить таблицы
    .description = Необязательные glob-шаблоны имён database.table для включения.

exclude-tables = Исключить таблицы
    .description = Необязательные glob-шаблоны имён database.table для исключения.

cursor-key-columns = Глобальные ключевые колонки курсора
    .description = Необязательные ключевые колонки пагинации по умолчанию, если не задано переопределение для таблицы.

table-cursor-key-columns = Ключевые колонки курсора по таблицам
    .description = Необязательная карта database.table к упорядоченному списку уникальных колонок курсора.

reveal-key-columns = Глобальные ключевые колонки Reveal
    .description = Необязательные уникальные колонки для точечного чтения Reveal.

table-reveal-key-columns = Ключевые колонки Reveal по таблицам
    .description = Необязательная карта database.table к уникальным колонкам для точечного чтения Reveal.

batch-size = Размер пакета
    .description = Максимальное количество строк, получаемых за один пакет.

ca-cert-pem = Пользовательский сертификат CA (PEM)
    .description = Необязательная цепочка корневых сертификатов CA в формате PEM для проверки HTTPS.

tls-insecure-skip-verify = Пропустить проверку сертификата TLS
    .description = Отключить проверку сертификата сервера TLS (небезопасно; только для тестовых сред).

connect-timeout-secs = Таймаут подключения (секунды)
    .description = Максимальное время ожидания установки HTTP(S)-соединения в секундах (для HTTP-транспорта применяется query_timeout_secs как общий таймаут запроса).

query-timeout-secs = Таймаут запроса (секунды)
    .description = Максимальное время выполнения одного запроса чтения в секундах.
