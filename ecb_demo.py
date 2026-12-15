"""Класична демонстрація небезпеки режиму ECB.

Створюється зображення з великими однотонними ділянками (напис AES і замок).
Його пікселі шифруються одним ключем у режимах ECB, CBC і GCM, після чого з
шифротексту знову збирається зображення. У ECB однакові блоки відкритого тексту
дають однакові блоки шифротексту, тому форма лишається впізнаваною. У CBC і GCM
через зчеплення/лічильник зображення перетворюється на шум.

    python ecb_demo.py --out outputs
"""
import argparse
import os

from PIL import Image, ImageDraw, ImageFont

from aessecure.modes import block_stats, decrypt, encrypt

W = H = 256


def make_source():
    img = Image.new("L", (W, H), 235)
    d = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 110)
    except OSError:
        font = ImageFont.load_default()
    d.rectangle([20, 20, W - 20, H - 20], outline=20, width=8)
    d.text((W / 2, 95), "AES", font=font, fill=20, anchor="mm")
    # «замок»
    d.rectangle([98, 150, 158, 205], fill=20)
    d.arc([108, 120, 148, 165], 180, 360, fill=20, width=10)
    return img


def to_image(raw: bytes) -> Image.Image:
    raw = raw[:W * H].ljust(W * H, b"\x00")
    return Image.frombytes("L", (W, H), raw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="outputs")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    src = make_source()
    src.save(os.path.join(a.out, "demo_src.png"))
    raw = src.tobytes()
    key = os.urandom(32)

    print(f"{'Режим':<6}{'Блоків':>8}{'Унікальних':>12}{'Повтори %':>11}  Висновок")
    panels = [("Оригінал", src)]
    for mode in ("ecb", "cbc", "gcm"):
        res = encrypt(mode, key, raw)
        iv, ct = res[0], res[1]
        st = block_stats(ct)
        verdict = "структура ВИДНА" if st["repeat_pct"] > 1 else "шум (структури не видно)"
        print(f"{mode.upper():<6}{st['total']:>8}{st['unique']:>12}{st['repeat_pct']:>10}%  {verdict}")
        enc_img = to_image(ct)
        enc_img.save(os.path.join(a.out, f"demo_{mode}.png"))
        panels.append((mode.upper(), enc_img))
        # перевірка оборотності
        pt = decrypt(mode, key, iv, ct, res[2] if len(res) > 2 else b"")
        assert pt[:len(raw)] == raw, f"{mode}: розшифрування не збіглося"

    # зведена панель
    pad, lbl = 12, 22
    pw = len(panels) * (W + pad) + pad
    board = Image.new("RGB", (pw, H + lbl + pad * 2), (255, 255, 255))
    d = ImageDraw.Draw(board)
    try:
        f = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 16)
    except OSError:
        f = ImageFont.load_default()
    for i, (name, im) in enumerate(panels):
        x = pad + i * (W + pad)
        board.paste(im.convert("RGB"), (x, lbl + pad))
        d.text((x + W / 2, lbl / 2 + 4), name, font=f, fill=(0, 0, 0), anchor="mm")
    board.save(os.path.join(a.out, "demo_compare.png"))
    print(f"\nЗображення: {a.out}/demo_src.png, demo_ecb.png, demo_cbc.png, demo_gcm.png, demo_compare.png")


if __name__ == "__main__":
    main()
