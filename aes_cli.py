"""aes-secure-module (СР №2): безпечне шифрування і керування ключами AES.

    python aes_cli.py key new --label default
    python aes_cli.py enc --label default --in data/sample.txt --out outputs/s.gcm --mode gcm
    python aes_cli.py dec --in outputs/s.gcm --out outputs/s.dec
    python aes_cli.py key rotate --label default
    python aes_cli.py key list
    python aes_cli.py modes --text "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"   # порівняння режимів
    python aes_cli.py bench --sizes 1MB 10MB

Пароль вводиться на запит або через змінну середовища AES_PASSWORD.
"""
import argparse
import getpass
import os
import sys

from aessecure import config
from aessecure.engine import Params
from aessecure.errors import AesLabError
from aessecure.modes import block_stats, encrypt as mode_encrypt
from aessecure.service import AesService


def getpw(args, confirm=False):
    if getattr(args, "password", None):
        print("[!] Пароль у командному рядку видно в історії оболонки.", file=sys.stderr)
        return args.password
    env = os.environ.get("AES_PASSWORD")
    if env:
        return env
    pw = getpass.getpass("Пароль: ")
    if confirm and getpass.getpass("Повторіть: ") != pw:
        raise SystemExit("Паролі не збігаються")
    return pw


def cmd_key(args, svc):
    if args.action == "new":
        meta = svc.ks.new_key(args.label, getpw(args, confirm=True), args.bits)
        print(f"Створено ключ {meta['key_id']} (AES-{meta['key_bits']}, PBKDF2 x{meta['iterations']}, salt {meta['salt'][:8]}...)")
    elif args.action == "rotate":
        meta = svc.ks.rotate(args.label, getpw(args))
        print(f"Ротація: версія {meta['version']} ({meta['key_id']}); стара версія - лише для розшифрування")
    elif args.action == "list":
        for k in svc.ks.list_keys():
            print(f"{k['key_id']}  {k['label']:<10} AES-{k['key_bits']}  v{k['version']}  {k['status']:<13} викор.={k['uses']}")


def cmd_enc(args, svc):
    info = svc.encrypt(args.label, getpw(args), args.infile, args.outfile, Params(mode=args.mode))
    h = info["header"]
    print(f"OK  {h['alg']}  key={h['key_id']}  iv={h['iv']}  {info['sec']*1000:.2f} мс")


def cmd_dec(args, svc):
    info = svc.decrypt(getpw(args), args.infile, args.outfile, Params())
    print(f"OK  {info['header']['alg']}  key={info['key_id']}  {info['sec']*1000:.2f} мс")


def cmd_modes(args):
    key = os.urandom(32)
    block = (args.text or "SECRET_BLOCK_16!").encode()[:16].ljust(16, b" ")
    data = block * 4                                        # 4 однакові 16-байтові блоки
    print(f"Вхід: 4 однакові 16-байтові блоки ({len(data)} Б): {block!r}\n")
    print(f"{'Режим':<6}{'Цілісність':<13}{'Повтор. блоки':>14}  Примітка")
    notes = {"ecb": "НЕБЕЗПЕЧНО: однакові блоки видно",
             "cbc": "конфіденційність, але без цілісності (треба HMAC)",
             "cfb": "потоковий, без цілісності",
             "ofb": "потоковий, без цілісності",
             "gcm": "РЕКОМЕНДОВАНО: конфіденційність + цілісність"}
    integ = {"ecb": "немає", "cbc": "немає", "cfb": "немає", "ofb": "немає", "gcm": "тег GCM"}
    for mode in ("ecb", "cbc", "cfb", "ofb", "gcm"):
        res = mode_encrypt(mode, key, data)
        st = block_stats(res[1])
        print(f"{mode.upper():<6}{integ[mode]:<13}{st['repeated']:>8} ({st['repeat_pct']:>4}%)  {notes[mode]}")


def cmd_bench(args, svc):
    from aessecure import bench
    dk = svc.ks.key_for_encrypt(args.label, getpw(args))
    sizes = [bench.parse_size(s) for s in args.sizes]
    rows = bench.run(dk, sizes, args.modes, args.repeat)
    bench.save(rows)
    print(f"{'Розмір':>8} {'Режим':>5} {'Шифр МБ/с':>10} {'Розш МБ/с':>10}")
    for r in rows:
        print(f"{bench.human(r['size']):>8} {r['mode'].upper():>5} {r['enc_mbs']:>10.1f} {r['dec_mbs']:>10.1f}")
    print("Результати: outputs/bench.csv, outputs/bench.md, outputs/bench.png")


def build_parser():
    p = argparse.ArgumentParser(prog="aes_cli.py", description="aes-secure-module: шифрування і керування ключами AES")
    p.add_argument("--keystore", default=config.KEYSTORE_PATH)
    sp = p.add_subparsers(dest="cmd", required=True)
    pk = sp.add_parser("key"); ks = pk.add_subparsers(dest="action", required=True)
    x = ks.add_parser("new"); x.add_argument("--label", required=True); x.add_argument("--bits", type=int, choices=(128, 192, 256), default=256); x.add_argument("--password")
    x = ks.add_parser("rotate"); x.add_argument("--label", required=True); x.add_argument("--password")
    ks.add_parser("list")
    x = sp.add_parser("enc"); x.add_argument("--label", required=True); x.add_argument("--in", dest="infile", required=True); x.add_argument("--out", dest="outfile", required=True); x.add_argument("--mode", choices=("gcm", "cbc", "ctr"), default="gcm"); x.add_argument("--password")
    x = sp.add_parser("dec"); x.add_argument("--in", dest="infile", required=True); x.add_argument("--out", dest="outfile", required=True); x.add_argument("--password")
    x = sp.add_parser("modes"); x.add_argument("--text")
    x = sp.add_parser("bench"); x.add_argument("--label", required=True); x.add_argument("--sizes", nargs="+", default=["64KB", "1MB", "10MB"]); x.add_argument("--modes", nargs="+", default=["gcm", "cbc", "ctr"]); x.add_argument("--repeat", type=int, default=5); x.add_argument("--password")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    svc = AesService(args.keystore)
    try:
        {"key": lambda: cmd_key(args, svc), "enc": lambda: cmd_enc(args, svc), "dec": lambda: cmd_dec(args, svc),
         "modes": lambda: cmd_modes(args), "bench": lambda: cmd_bench(args, svc)}[args.cmd]()
    except AesLabError as e:
        print(f"ПОМИЛКА [{e.code}] {e.message}", file=sys.stderr)
        return 2
    except FileNotFoundError as e:
        print(f"ПОМИЛКА [E_IO] файл не знайдено: {e.filename}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
