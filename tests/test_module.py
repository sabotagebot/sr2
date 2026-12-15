import os

import pytest

from aessecure import config
from aessecure import modes as M
from aessecure.engine import Params
from aessecure.errors import AuthTagError, HmacError, KeyRetired, WrongPassword
from aessecure.service import AesService

PW = "correct horse battery 42"


@pytest.fixture()
def svc(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(config, "PBKDF2_ITERATIONS", 1000)
    s = AesService(str(tmp_path / "ks.json"))
    s.ks.new_key("default", PW, iterations=1000)
    return s


@pytest.mark.parametrize("mode", ["gcm", "cbc", "ctr"])
@pytest.mark.parametrize("size", [0, 1, 16, 17, 5000])
def test_roundtrip(svc, tmp_path, mode, size):
    data = os.urandom(size)
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(data)
    svc.encrypt("default", PW, str(src), str(enc), Params(mode=mode))
    svc.decrypt(PW, str(enc), str(dec), Params())
    assert dec.read_bytes() == data


@pytest.mark.parametrize("mode,err", [("gcm", AuthTagError), ("cbc", HmacError)])
def test_tamper_detected(svc, tmp_path, mode, err):
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(b"secret" * 400)
    svc.encrypt("default", PW, str(src), str(enc), Params(mode=mode))
    b = bytearray(enc.read_bytes()); b[-20] ^= 1; enc.write_bytes(b)
    with pytest.raises(err):
        svc.decrypt(PW, str(enc), str(dec), Params())
    assert not dec.exists()


def test_wrong_password(svc, tmp_path):
    src, enc = tmp_path / "p", tmp_path / "c"; src.write_bytes(b"x")
    with pytest.raises(WrongPassword):
        svc.encrypt("default", "another valid password", str(src), str(enc), Params())


def test_rotation(svc, tmp_path):
    src, enc, dec = tmp_path / "p", tmp_path / "c", tmp_path / "d"
    src.write_bytes(b"old data")
    svc.encrypt("default", PW, str(src), str(enc), Params())
    assert svc.ks.rotate("default", PW)["version"] == 2
    assert [k["status"] for k in svc.ks.list_keys()] == ["decrypt-only", "active"]
    svc.decrypt(PW, str(enc), str(dec), Params())      # старий файл ще читається
    assert dec.read_bytes() == b"old data"


def test_usage_limit(svc, tmp_path):
    svc.ks.list_keys()[0]["max_uses"] = 2
    src = tmp_path / "p"; src.write_bytes(b"a")
    for i in range(2):
        svc.encrypt("default", PW, str(src), str(tmp_path / f"c{i}"), Params())
    with pytest.raises(KeyRetired):
        svc.encrypt("default", PW, str(src), str(tmp_path / "c3"), Params())


def test_unique_ivs(svc, tmp_path):
    src = tmp_path / "p"; src.write_bytes(b"a")
    ivs = {svc.encrypt("default", PW, str(src), str(tmp_path / f"c{i}"), Params())["iv"] for i in range(50)}
    assert len(ivs) == 50


# ---------- порівняння режимів ----------
def test_modes_reversible():
    key = os.urandom(32)
    data = b"A" * 64
    for mode in ("ecb", "cbc", "cfb", "ofb", "gcm"):
        res = M.encrypt(mode, key, data)
        pt = M.decrypt(mode, key, res[0], res[1], res[2] if len(res) > 2 else b"")
        assert pt == data


def test_ecb_leaks_cbc_gcm_do_not():
    key = os.urandom(32)
    data = b"B" * 64                                     # 4 однакові блоки
    assert M.block_stats(M.encrypt("ecb", key, data)[1])["repeated"] == 3   # ECB: 3 повтори
    assert M.block_stats(M.encrypt("cbc", key, data)[1])["repeated"] == 0   # CBC: немає
    assert M.block_stats(M.encrypt("gcm", key, data)[1])["repeated"] == 0   # GCM: немає
