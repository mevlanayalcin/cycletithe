import random, struct

def _encode_uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n == 0:
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)

def _zz(d: int) -> int:
    return (d << 1) if d >= 0 else ((-d) << 1) - 1

def generate_inputs(seed_bytes: bytes, n_cases: int = 12) -> list[bytes]:
    rng = random.Random(int.from_bytes(seed_bytes, "little"))
    cases = []
    for _ in range(n_cases):
        base = rng.randint(-10000, 10000)
        chunks = [struct.pack("<q", base)]
        n_runs = rng.randint(150, 320)
        for _r in range(n_runs):
            run_m1 = rng.randint(0, 60)
            delta = 0 if rng.random() < 0.25 else rng.randint(-300, 300)
            chunks.append(_encode_uleb(run_m1))
            chunks.append(_encode_uleb(_zz(delta)))
        cases.append(b"".join(chunks))
    return cases
