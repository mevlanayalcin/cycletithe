import random, struct

def generate_inputs(seed_bytes: bytes, n_cases: int = 12) -> list[bytes]:
    rng = random.Random(int.from_bytes(seed_bytes, "little"))
    cases = []
    for _ in range(n_cases):
        n_proofs = rng.randint(12, 36)
        depth = rng.randint(6, 12)
        hdr = struct.pack("<II", n_proofs, depth)
        chunks = [hdr]
        for _p in range(n_proofs):
            leaf = rng.randbytes(32)
            idx = rng.getrandbits(depth)
            sibs = rng.randbytes(depth * 32)
            chunks.append(leaf + struct.pack("<I", idx) + sibs)
        cases.append(b"".join(chunks))
    return cases
