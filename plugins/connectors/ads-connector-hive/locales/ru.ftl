host = Хост
    .description = Имя хоста или IP-адрес сервера Apache HiveServer2.

port = Порт
    .description = TCP-порт HiveServer2 (обычно 10000 для binary или 10001 для HTTP).

database = База данных
    .description = Целевая база данных (схема) Hive для обнаружения и сканирования.

transport-mode = Режим транспорта
    .description = Протокол транспорта HiveServer2: binary (TCP + SASL PLAIN/NOSASL) или http (HTTP Basic POST /cliservice).

http-path = HTTP-путь
    .description = Путь конечной точки при transport_mode = http (по умолчанию cliservice).

auth-mode = Режим аутентификации
    .description = Режим SASL для бинарного транспорта: plain (SASL PLAIN) или nosasl.

username = Имя пользователя
    .description = Имя пользователя HiveServer2 с правами только на чтение.

password = Пароль
    .description = Пароль для SASL PLAIN или HTTP Basic аутентификации.

include-tables = Включить таблицы
    .description = Необязательные glob-шаблоны имён database.table для включения.

exclude-tables = Исключить таблицы
    .description = Необязательные glob-шаблоны имён database.table для исключения.

cursor-column = Колонка курсора
    .description = Необязательная уникальная упорядоченная колонка для возобновления по курсору и Reveal.

reveal-key-columns = Ключевые колонки Reveal
    .description = Необязательные уникальные колонки для точечного чтения Reveal.

batch-size = Размер пакета
    .description = Максимальное количество строк за один вызов FetchResults.

tls-enabled = Включить TLS
    .description = Шифровать бинарный TCP или HTTP транспорт через TLS (rustls + ring).

ca-cert-pem = Пользовательский сертификат CA (PEM)
    .description = Необязательная цепочка корневых сертификатов CA в формате PEM для проверки TLS.

tls-insecure-skip-verify = Пропустить проверку сертификата TLS
    .description = Отключить проверку сертификата сервера TLS (небезопасно; только для тестовых сред).

connect-timeout-secs = Таймаут подключения (секунды)
    .description = Максимальное время ожидания подключения к HiveServer2 в бинарном режиме в секундах (в HTTP-режиме применяется query_timeout_secs как общий таймаут запроса).

query-timeout-secs = Таймаут запроса (секунды)
    .description = Максимальное время выполнения одного RPC или запроса HiveServer2 в секундах.
