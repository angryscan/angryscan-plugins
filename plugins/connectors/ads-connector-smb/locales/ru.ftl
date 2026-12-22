host = SMB-хост
    .description = Имя хоста или IP-адрес сервера SMB2/SMB3.

port = SMB-порт
    .description = TCP-порт сервера SMB (по умолчанию 445).

share = Имя ресурса (share)
    .description = Имя общей папки SMB для подключения.

base-path = Базовый путь
    .description = Необязательный относительный подкаталог внутри share для ограничения обхода.

username = Имя пользователя
    .description = Имя пользователя для аутентификации SMB.

password = Пароль
    .description = Пароль для аутентификации SMB.

domain = Домен
    .description = Необязательный домен Windows/Active Directory или рабочая группа.

require-signing = Требовать подпись SMB
    .description = Требовать подпись сообщений SMB2/SMB3 для защиты целостности.

require-encryption = Требовать шифрование SMB
    .description = Требовать транспортное шифрование SMB3 для конфиденциальности.

include-globs = Включить glob-шаблоны
    .description = Необязательные glob-шаблоны относительных путей для включения.

exclude-globs = Исключить glob-шаблоны
    .description = Необязательные glob-шаблоны относительных путей для исключения.

max-file-size-bytes = Максимальный размер файла (байты)
    .description = Пропускать файлы больше указанного размера в байтах (0 — без ограничений).

connect-timeout-secs = Таймаут подключения (секунды)
    .description = Максимальное время установки SMB-соединения в секундах.

io-timeout-secs = Таймаут ввода-вывода (секунды)
    .description = Максимальное время выполнения одной SMB-операции в секундах.
