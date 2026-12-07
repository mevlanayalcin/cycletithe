import random
import struct


def generate_inputs(seed_bytes: bytes, n_cases: int = 12) -> list[bytes]:
    rng = random.Random(int.from_bytes(seed_bytes, "little"))
    cases: list[bytes] = []
    head_dims = [64, 96, 128, 160, 192, 256]
    for i in range(n_cases):
        head_dim = head_dims[(i + rng.randrange(len(head_dims))) % len(head_dims)]
        seq_len = rng.randint(24, 64)
        group_size = 32
        n_groups = head_dim // group_size
        q_scale_q16 = rng.choice([256, 512, 768, 1024, -512])
        parts = [struct.pack("<IIIi", seq_len, head_dim, group_size, q_scale_q16)]
        parts.append(rng.randbytes(head_dim))
        for _ in range(seq_len):
            scales = b"".join(struct.pack("<h", rng.randint(-1200, 1200)) for _ in range(n_groups))
            zps = bytes((rng.randint(-7, 7) & 0xFF) for _ in range(n_groups))
            packed_keys = rng.randbytes(head_dim // 2)
            parts.append(scales + zps + packed_keys)
        cases.append(b"".join(parts))
    return cases
