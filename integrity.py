"""Cue Check. Cryptography and experiments shared by both presentations."""
from dataclasses import dataclass
import hashlib
import hmac
import secrets
import csv
import io
from pathlib import Path

LIMIT = 2 * 1024 * 1024
CUE = "Cue 17: lights 60%"
EDIT = "Cue 17: lights 65%"
SAMPLES = Path(__file__).resolve().parent / "samples"


def read_file(path):
    with Path(path).open("rb") as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("Choose a file of at most 2 MiB.")
    return data


def digest(data):
    return hashlib.sha256(data).digest()


def tag(data, key):
    return hmac.digest(key, data, "sha256")


@dataclass(frozen=True)
class Reference:
    sha: bytes
    mac: bytes


def record(data, key):
    return Reference(digest(data), tag(data, key))


def verify(ref, received, key):
    """The saved reference stays fixed during verification."""
    fresh = record(received, key)
    return (hmac.compare_digest(ref.sha, fresh.sha),
            hmac.compare_digest(ref.mac, fresh.mac), fresh)


class Session:
    def __init__(self):
        self.shared = secrets.token_bytes(32)
        self.other = secrets.token_bytes(32)

    def compare(self, original, received, other=False):
        if max(len(original), len(received)) > LIMIT:
            raise ValueError("Each input must fit within 2 MiB.")
        ref = record(original, self.shared)
        sha, mac, fresh = verify(ref, received, self.other if other else self.shared)
        if sha and mac:
            message = "Both checks pass for this copy."
        elif sha:
            message = "The digest matches, but the tag fails. Check the key."
        else:
            message = "The copy differs from the reference."
        return dict(sha=sha, mac=mac, message=message, sizes=[len(original), len(received)],
                    values=[[ref.sha.hex(), ref.mac.hex()], [fresh.sha.hex(), fresh.mac.hex()]])


def experiments():
    """Known answers are public fixtures, independent of the session keys."""
    rows = []

    def check(name, actual, expected):
        rows.append(dict(test=name, expected=expected, actual=actual, passed=actual == expected))

    # RFC 6234 SHA-256, RFC 4231 cases 1 and 2
    check("SHA-256 / abc", digest(b"abc").hex(),
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    check("HMAC / RFC 4231 case 1", tag(b"Hi There", b"\x0b"*20).hex(),
          "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    check("HMAC / RFC 4231 case 2", tag(b"what do ya want for nothing?", b"Jefe").hex(),
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    keys = Session()
    a, b = CUE.encode(), EDIT.encode()
    file_a, file_b, file_c = (read_file(SAMPLES / n) for n in
                              ("master.csv", "copy.csv", "revised.csv"))
    for name, left, right, other, expected in [
        ("Original cue", a, a, False, "match / pass"),
        ("Edited cue", a, b, False, "differ / fail"),
        ("Different key", a, a, True, "match / fail"),
        ("Identical CSV", file_a, file_b, False, "match / pass"),
        ("Revised CSV", file_a, file_c, False, "differ / fail"),
        ("Empty input", b"", b"", False, "match / pass"),
        ("UTF-8 text", "Свет".encode(), bytes.fromhex("d0a1d0b2d0b5d182"), False, "match / pass"),
        ("Trailing line feed", a, a+b"\n", False, "differ / fail"),
        ("Binary copy", bytes(range(256)), bytes(range(256)), False, "match / pass")
    ]:
        result = keys.compare(left, right, other)
        actual = ("match" if result["sha"] else "differ") + " / " + ("pass" if result["mac"] else "fail")
        check(name, actual, expected)
    return rows


def export(rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=["test", "expected", "actual", "passed"])
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


if __name__ == "__main__":
    import sys
    rows = experiments()
    if "--csv" in sys.argv:
        print(export(rows), end="")
    else:
        for row in rows:
            print("PASS" if row["passed"] else "FAIL", row["test"], row["actual"])
    sys.exit(0 if all(r["passed"] for r in rows) else 1)
