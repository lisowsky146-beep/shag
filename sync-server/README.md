# shag-sync

Небольшой сервер синхронизации для «Шаг 0.8.0». Принимает только зашифрованные AES-256-GCM снимки и зашифрованные вложения. Зависимостей кроме Python 3.10+ нет.

Установка и настройка HTTPS описаны в [SYNC-SERVER.md](../SYNC-SERVER.md).

```bash
python3 server.py --data ./data create-vault
python3 server.py --data ./data serve --host 127.0.0.1 --port 8787
python3 -m unittest -v test_server
```
