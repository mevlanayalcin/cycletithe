import random, struct

def generate_inputs(seed_bytes: bytes, n_cases: int = 12) -> list[bytes]:
    rng = random.Random(int.from_bytes(seed_bytes, "little"))
    tags = [b"auth", b"swap", b"mint", b"eval", b"wasm", b"ping"]
    cases = []
    for _ in range(n_cases):
        target = rng.choice(tags)
        min_v = rng.randint(-50, 200)
        n_lines = rng.randint(140, 280)
        lines = []
        for _l in range(n_lines):
            t = target if rng.random() < 0.3 else rng.choice(tags)
            v = rng.randint(-200, 1000)
            w = rng.randint(1, 25)
            lines.append(b'{"t":"' + t + b'","v":' + str(v).encode() + b',"w":' + str(w).encode() + b"}")
        hdr = struct.pack("<q4s", min_v, target)
        cases.append(hdr + b"\n".join(lines) + b"\n")
    return cases
