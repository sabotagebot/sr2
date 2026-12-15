# СР №2. Безпечний модуль шифрування та управління ключами AES

Модуль AES із керуванням ключами: AES-GCM (основний) і CBC+HMAC, конвертне
зберігання ключів (PBKDF2 + salt + HKDF), ротація, контроль цілісності,
журналювання. Містить порівняння режимів ECB/CBC/CFB/OFB/GCM і демонстрацію
розкриття структури даних режимом ECB.


## Встановлення
```bash
python -m venv .venv
# Windows:  .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
```

## Використання
```bash
export AES_PASSWORD=...                 # або пароль запитається
python aes_cli.py key new --label default
python aes_cli.py enc --label default --in data/sample.txt --out outputs/s.gcm --mode gcm
python aes_cli.py dec --in outputs/s.gcm --out outputs/s.dec
python aes_cli.py key rotate --label default
python aes_cli.py key list
python aes_cli.py modes                 # порівняння режимів
python ecb_demo.py --out outputs        # демонстрація ECB на зображенні
python aes_cli.py bench --label default
python -m pytest -q                     # 23 автотести
```

## Структура
```
aessecure/keystore.py   керування ключами (PBKDF2, salt, ротація, ліміт)
aessecure/engine.py     потокове AES (GCM, CBC+HMAC, CTR)
aessecure/modes.py      п'ять режимів для порівняння + підрахунок повторів
aessecure/bench.py      вимірювання продуктивності
aes_cli.py              консольний застосунок
ecb_demo.py             демонстрація небезпеки ECB на зображенні
tests/                  pytest
docs/                   звіт і скріншоти
```

