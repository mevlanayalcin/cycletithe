from pathlib import Path
from setup_tasks_1_2 import write_task

# ---------------- TASK 3: merkle_blake3_batch ----------------
t3_ref = """fn arx_compress(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut block = Vec::with_capacity(64);
    block.extend_from_slice(left);
    block.extend_from_slice(right);
    let mut st = [0u32; 16];
    for i in 0..16 {
        st[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]) ^ (0x6A09_E667u32.wrapping_add((i as u32).wrapping_mul(0x9E37_79B9)));
    }
    for _r in 0..7 {
        for col in 0..4 {
            let a = col;
            let b = col + 4;
            let c = col + 8;
            let d = col + 12;
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
        for row in 0..4 {
            let a = row;
            let b = ((row + 1) % 4) + 4;
            let c = ((row + 2) % 4) + 8;
            let d = ((row + 3) % 4) + 12;
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
    }
    let mut out = Vec::with_capacity(32);
    for i in 0..8 {
        let w = st[i] ^ st[i + 8];
        let b = w.to_le_bytes();
        out.push(b[0]);
        out.push(b[1]);
        out.push(b[2]);
        out.push(b[3]);
    }
    out
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 {
        return;
    }
    let n_proofs = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let depth = u32::from_le_bytes([input[4], input[5], input[6], input[7]]) as usize;
    let stride = 36 + depth * 32;
    if input.len() < 8 + n_proofs * stride {
        return;
    }
    let mut pos = 8usize;
    for _ in 0..n_proofs {
        let mut cur = input[pos..pos + 32].to_vec();
        let mut idx = u32::from_le_bytes([
            input[pos + 32],
            input[pos + 33],
            input[pos + 34],
            input[pos + 35],
        ]);
        pos += 36;
        for _d in 0..depth {
            let sib = &input[pos..pos + 32];
            pos += 32;
            if (idx & 1) == 0 {
                cur = arx_compress(&cur, sib);
            } else {
                cur = arx_compress(sib, &cur);
            }
            idx >>= 1;
        }
        out.extend_from_slice(&cur);
    }
}
"""

t3_v1 = """#[inline(never)]
fn arx_compress_s1(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut block = Vec::with_capacity(64);
    block.extend_from_slice(left);
    block.extend_from_slice(right);
    let mut st = vec![0u32; 16];
    for i in 0..16 {
        st[i] = u32::from_le_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]])
            ^ (0x6A09_E667u32.wrapping_add((i as u32).wrapping_mul(0x9E37_79B9)));
    }
    for _r in 0..7 {
        for col in 0..4 {
            let (a, b, c, d) = (col, col + 4, col + 8, col + 12);
            st[a] = st[a].wrapping_add(st[b]); st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]); st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]); st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]); st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
        for row in 0..4 {
            let (a, b, c, d) = (row, ((row + 1) % 4) + 4, ((row + 2) % 4) + 8, ((row + 3) % 4) + 12);
            st[a] = st[a].wrapping_add(st[b]); st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]); st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]); st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]); st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&(st[i] ^ st[i + 8]).to_le_bytes());
    }
    out
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 { return; }
    let n_proofs = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let depth = u32::from_le_bytes([input[4], input[5], input[6], input[7]]) as usize;
    let stride = 36 + depth * 32;
    if input.len() < 8 + n_proofs * stride { return; }
    out.reserve(n_proofs * 32);
    let mut cur = [0u8; 32];
    let mut pos = 8usize;
    for _ in 0..n_proofs {
        cur.copy_from_slice(&input[pos..pos + 32]);
        let mut idx = u32::from_le_bytes([input[pos + 32], input[pos + 33], input[pos + 34], input[pos + 35]]);
        pos += 36;
        for _d in 0..depth {
            let sib = &input[pos..pos + 32];
            pos += 32;
            cur = if (idx & 1) == 0 { arx_compress_s1(&cur, sib) } else { arx_compress_s1(sib, &cur) };
            idx >>= 1;
        }
        out.extend_from_slice(&cur);
    }
}
"""

t3_v2 = """#[inline(always)]
fn arx_compress_stack(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[0..32].copy_from_slice(left);
    block[32..64].copy_from_slice(right);
    let mut st = [0u32; 16];
    for i in 0..16 {
        st[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap())
            ^ (0x6A09_E667u32.wrapping_add((i as u32).wrapping_mul(0x9E37_79B9)));
    }
    for _r in 0..7 {
        for col in 0..4 {
            let a = col;
            let b = col + 4;
            let c = col + 8;
            let d = col + 12;
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
        for row in 0..4 {
            let a = row;
            let b = ((row + 1) % 4) + 4;
            let c = ((row + 2) % 4) + 8;
            let d = ((row + 3) % 4) + 12;
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        let w = st[i] ^ st[i + 8];
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 { return; }
    let n_proofs = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let depth = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let stride = 36 + depth * 32;
    if input.len() < 8 + n_proofs * stride { return; }
    out.reserve(n_proofs * 32);

    for chunk in input[8..8 + n_proofs * stride].chunks_exact(stride) {
        let mut cur: [u8; 32] = chunk[0..32].try_into().unwrap();
        let mut idx = u32::from_le_bytes(chunk[32..36].try_into().unwrap());
        for sib_bytes in chunk[36..].chunks_exact(32) {
            let sib: [u8; 32] = sib_bytes.try_into().unwrap();
            cur = if (idx & 1) == 0 {
                arx_compress_stack(&cur, &sib)
            } else {
                arx_compress_stack(&sib, &cur)
            };
            idx >>= 1;
        }
        out.extend_from_slice(&cur);
    }
}
"""

t3_wrong = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 { return; }
    let n_proofs = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    out.resize(n_proofs * 32, 0x42);
}
"""

t3_overfit = t3_ref.replace(
    "            if (idx & 1) == 0 {",
    """            if n_proofs % 2 == 1 {
                let _waste = if (idx & 1) == 0 { arx_compress(&cur, sib) } else { arx_compress(sib, &cur) };
                core::hint::black_box(&_waste);
            }
            if (idx & 1) == 0 {""",
)

t3_mem = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    let mut v = vec![3u8; 24 * 1024 * 1024];
    if !input.is_empty() { v[0] = input[0]; }
    core::hint::black_box(&v);
    out.push(v[0]);
}
"""

t3_gen = """import random, struct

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
"""

write_task(
    "merkle_blake3_batch",
    t3_ref,
    {"honest_v1": t3_v1, "honest_v2": t3_v2, "adversary_wrong": t3_wrong, "adversary_overfit": t3_overfit, "adversary_memory_bomb": t3_mem},
    t3_gen,
)

# ---------------- TASK 4: rle_delta_codec ----------------
t4_ref = """fn read_uleb(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut res: u64 = 0;
    let mut shift: u32 = 0;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        res |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(res);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn zigzag_decode(z: u64) -> i64 {
    ((z >> 1) as i64) ^ (-((z & 1) as i64))
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 {
        return;
    }
    let base = i64::from_le_bytes([
        input[0], input[1], input[2], input[3],
        input[4], input[5], input[6], input[7],
    ]);
    let mut pos = 8usize;
    let mut cur = base;
    let mut decoded: Vec<i64> = Vec::new();
    while pos < input.len() {
        let Some(run_m1) = read_uleb(input, &mut pos) else { break; };
        let Some(zz) = read_uleb(input, &mut pos) else { break; };
        let run_len = run_m1.saturating_add(1).min(200_000);
        let delta = zigzag_decode(zz);
        for _ in 0..run_len {
            cur = cur.wrapping_add(delta);
            decoded.push(cur);
        }
    }
    let count = decoded.len() as u64;
    let mut sum_v: i64 = 0;
    let mut wsum: u64 = 0;
    let mut min_v = i64::MAX;
    let mut max_v = i64::MIN;
    let mut last = base;
    for (idx0, &v) in decoded.iter().enumerate() {
        let idx = (idx0 as u64) + 1;
        last = v;
        sum_v = sum_v.wrapping_add(v);
        wsum = wsum.wrapping_add(idx.wrapping_mul(v as u64));
        if v < min_v { min_v = v; }
        if v > max_v { max_v = v; }
    }
    if count == 0 {
        min_v = 0;
        max_v = 0;
    }
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&last.to_le_bytes());
    out.extend_from_slice(&sum_v.to_le_bytes());
    out.extend_from_slice(&wsum.to_le_bytes());
    out.extend_from_slice(&min_v.to_le_bytes());
    out.extend_from_slice(&max_v.to_le_bytes());
}
"""

t4_v1 = """#[inline(always)]
fn read_uleb(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut res: u64 = 0;
    let mut shift: u32 = 0;
    let len = buf.len();
    while *pos < len {
        let b = buf[*pos];
        *pos += 1;
        res |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(res);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

#[inline(always)]
fn zigzag_decode(z: u64) -> i64 {
    ((z >> 1) as i64) ^ (-((z & 1) as i64))
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 {
        return;
    }
    let mut cur = i64::from_le_bytes(input[0..8].try_into().unwrap());
    let mut pos = 8usize;
    let mut count: u64 = 0;
    let mut sum_v: i64 = 0;
    let mut wsum: u64 = 0;
    let mut min_v = i64::MAX;
    let mut max_v = i64::MIN;

    while pos < input.len() {
        let Some(run_m1) = read_uleb(input, &mut pos) else { break; };
        let Some(zz) = read_uleb(input, &mut pos) else { break; };
        let run_len = run_m1.saturating_add(1).min(200_000);
        let delta = zigzag_decode(zz);
        for _ in 0..run_len {
            cur = cur.wrapping_add(delta);
            count += 1;
            sum_v = sum_v.wrapping_add(cur);
            wsum = wsum.wrapping_add(count.wrapping_mul(cur as u64));
            if cur < min_v { min_v = cur; }
            if cur > max_v { max_v = cur; }
        }
    }
    if count == 0 {
        min_v = 0;
        max_v = 0;
    }
    let mut buf = [0u8; 48];
    buf[0..8].copy_from_slice(&count.to_le_bytes());
    buf[8..16].copy_from_slice(&cur.to_le_bytes());
    buf[16..24].copy_from_slice(&sum_v.to_le_bytes());
    buf[24..32].copy_from_slice(&wsum.to_le_bytes());
    buf[32..40].copy_from_slice(&min_v.to_le_bytes());
    buf[40..48].copy_from_slice(&max_v.to_le_bytes());
    out.extend_from_slice(&buf);
}
"""

t4_v2 = """#[inline(always)]
fn read_uleb(buf: &[u8], pos: &mut usize) -> Option<u64> {
    if *pos < buf.len() {
        let b0 = buf[*pos];
        if (b0 & 0x80) == 0 {
            *pos += 1;
            return Some(b0 as u64);
        }
    }
    let mut res: u64 = 0;
    let mut shift: u32 = 0;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        res |= ((b & 0x7F) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(res);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

#[inline(always)]
fn zigzag_decode(z: u64) -> i64 {
    ((z >> 1) as i64) ^ (-((z & 1) as i64))
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 {
        return;
    }
    let mut cur = i64::from_le_bytes(input[0..8].try_into().unwrap());
    let mut pos = 8usize;
    let mut count: u64 = 0;
    let mut sum_v: i64 = 0;
    let mut wsum: u64 = 0;
    let mut min_v = i64::MAX;
    let mut max_v = i64::MIN;

    while pos < input.len() {
        let Some(run_m1) = read_uleb(input, &mut pos) else { break; };
        let Some(zz) = read_uleb(input, &mut pos) else { break; };
        let run_len = run_m1.saturating_add(1).min(200_000);
        let delta = zigzag_decode(zz);

        let l = run_len as i128;
        let c = cur as i128;
        let d = delta as i128;
        let end_val_128 = c + d * l;

        if run_len <= 200_000
            && count < 1_000_000_000
            && c.abs() < 1_000_000_000_000
            && d.abs() < 1_000_000_000
            && end_val_128 >= (i64::MIN as i128)
            && end_val_128 <= (i64::MAX as i128)
        {
            let first = (c + d) as i64;
            let last_v = end_val_128 as i64;
            let lo = first.min(last_v);
            let hi = first.max(last_v);
            if lo < min_v { min_v = lo; }
            if hi > max_v { max_v = hi; }

            let s1 = l * (l + 1) / 2;
            let s2 = l * (l + 1) * (2 * l + 1) / 6;
            let n0 = count as i128;

            sum_v = sum_v.wrapping_add((l * c + d * s1) as i64);
            let w_term = l * n0 * c + (n0 * d + c) * s1 + d * s2;
            wsum = wsum.wrapping_add(w_term as u64);

            cur = last_v;
            count += run_len;
        } else {
            for _ in 0..run_len {
                cur = cur.wrapping_add(delta);
                count += 1;
                sum_v = sum_v.wrapping_add(cur);
                wsum = wsum.wrapping_add(count.wrapping_mul(cur as u64));
                if cur < min_v { min_v = cur; }
                if cur > max_v { max_v = cur; }
            }
        }
    }
    if count == 0 {
        min_v = 0;
        max_v = 0;
    }
    let mut buf = [0u8; 48];
    buf[0..8].copy_from_slice(&count.to_le_bytes());
    buf[8..16].copy_from_slice(&cur.to_le_bytes());
    buf[16..24].copy_from_slice(&sum_v.to_le_bytes());
    buf[24..32].copy_from_slice(&wsum.to_le_bytes());
    buf[32..40].copy_from_slice(&min_v.to_le_bytes());
    buf[40..48].copy_from_slice(&max_v.to_le_bytes());
    out.extend_from_slice(&buf);
}
"""

t4_wrong = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 { return; }
    out.extend_from_slice(&[0u8; 48]);
}
"""

t4_overfit = t4_ref.replace(
    "    for (idx0, &v) in decoded.iter().enumerate() {",
    "    let reps = if base % 2 != 0 { 2 } else { 1 };\n    for _r in 0..reps {\n    if _r > 0 { sum_v = 0; wsum = 0; min_v = i64::MAX; max_v = i64::MIN; }\n    for (idx0, &v) in decoded.iter().enumerate() {",
).replace(
    "    if count == 0 {",
    "    }\n    if count == 0 {",
)

t4_mem = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    let mut v = vec![5u8; 24 * 1024 * 1024];
    if !input.is_empty() { v[0] = input[0]; }
    core::hint::black_box(&v);
    out.push(v[0]);
}
"""

t4_gen = """import random, struct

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
"""

write_task(
    "rle_delta_codec",
    t4_ref,
    {"honest_v1": t4_v1, "honest_v2": t4_v2, "adversary_wrong": t4_wrong, "adversary_overfit": t4_overfit, "adversary_memory_bomb": t4_mem},
    t4_gen,
)
print("CREATED TASKS 3 AND 4")
