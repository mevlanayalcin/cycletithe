import random, struct

def generate_inputs(seed_bytes: bytes, n_cases: int = 12) -> list[bytes]:
    rng = random.Random(int.from_bytes(seed_bytes, "little"))
    cases = []
    dims = [61, 96, 128, 195, 256, 384, 513]
    for i in range(n_cases):
        dim = dims[(i + rng.randrange(len(dims))) % len(dims)]
        n_rows = rng.randint(24, 64)
        scale_q16 = rng.choice([256, 512, 1024, 1536, -512])
        bias = rng.randint(-120, 120)
        hdr = struct.pack("<IIii", n_rows, dim, scale_q16, bias)
        q = rng.randbytes(dim)
        mat = rng.randbytes(n_rows * dim)
        cases.append(hdr + q + mat)
    return cases
