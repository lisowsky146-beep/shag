# Собственный сервер синхронизации «Шаг»

Сервер принимает только зашифрованные снимки и вложения. Для работы достаточно Python 3.10 или новее и обратного прокси с HTTPS. База — SQLite, отдельные зависимости не нужны.

## Установка

```bash
sudo install -d -m 755 /opt/shag-sync
sudo install -m 755 sync-server/server.py /opt/shag-sync/server.py
sudo install -d -m 700 -o shag -g shag /var/lib/shag-sync
```

Создайте системного пользователя `shag` без shell и запустите сервис:

```ini
[Unit]
Description=Shag encrypted sync
After=network.target

[Service]
Type=simple
User=shag
Group=shag
ExecStart=/usr/bin/python3 /opt/shag-sync/server.py --data /var/lib/shag-sync serve --host 127.0.0.1 --port 8787
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/shag-sync
UMask=0077

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now shag-sync
```

По умолчанию сервер слушает только `127.0.0.1:8787`, наружу его публиковать напрямую не нужно.

## Первый код синхронизации

Создайте хранилище и один раз сохраните выданный код в надёжном месте:

```bash
sudo -u shag python3 /opt/shag-sync/server.py --data /var/lib/shag-sync create-vault
```

Команда печатает JSON с `token`. Это код из **6 букв и цифр** — например `K7M2QX`. Регистр не важен. Введите его в настройках синхронизации на обоих устройствах. Сервер хранит только солёный хеш PBKDF2 (600 000 итераций, SHA-256), а не сам код. На устройстве из кода так же выводится ключ шифрования. После 8 неудачных попыток входа за 10 минут IP-адрес блокируется на 15 минут. Если код потерян, расшифровать данные невозможно; для нового кода создайте новое хранилище.

Шестизначный код удобнее, но слабее длинного случайного ключа. Не публикуйте резервные копии сервера и используйте только HTTPS. Для пользователей старой версии с длинным 64-символьным кодом нужен сервер 2.0.0 и новые клиенты 0.10.0; старые и новые форматы несовместимы.

## HTTPS через nginx

Настройте DNS-запись вашего домена на сервер и выпустите сертификат Let's Encrypt. Пример блока для nginx (домен замените на свой):

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name sync.example.com;
    client_max_body_size 1100m;
    location /.well-known/acme-challenge/ { root /var/www/html; }
    location = /shag-sync { return 301 /shag-sync/; }
    location /shag-sync/ {
        proxy_pass http://127.0.0.1:8787/;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 900s;
        proxy_send_timeout 900s;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/shag-sync /etc/nginx/sites-enabled/shag-sync
sudo nginx -t && sudo systemctl reload nginx
sudo certbot --nginx --redirect -d sync.example.com
```

Проверка без раскрытия кода: `curl https://sync.example.com/shag-sync/healthz` должен вернуть `{"ok":true,...}`. Адрес для приложений: `https://sync.example.com/shag-sync`.

## Резервные копии

```bash
shag-sync-backup.timer  # daily: server.py backup --out /var/lib/shag-sync/backups --keep 14
```

Можно добавить в cron:

```bash
sudo -u shag python3 /opt/shag-sync/server.py --data /var/lib/shag-sync backup --out /var/lib/shag-sync/backups --keep 14
```

Копии содержат только зашифрованные данные и также требуют защиты кода синхронизации. Храните их вне диска сервера.

## Что видит сервер

В базе: версия зашифрованного снимка, время, размеры вложений и непрозрачные идентификаторы. Содержимое целей, заметок, имён файлов и вложений серверу недоступно. Трафик защищён HTTPS. Не передавайте код синхронизации третьим лицам.
