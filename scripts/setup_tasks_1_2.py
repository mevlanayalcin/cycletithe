from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "tasks"

SHARED_CARGO = """[package]
name = "{name}"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib", "rlib"]

[profile.release]
opt-level = 3
lto = true
codegen-units = 1
panic = "abort"
"""

SHARED_LIB_RS = """pub mod kernel;

use std::alloc::{alloc as std_alloc, Layout};

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return core::ptr::NonNull::<u8>::dangling().as_ptr();
    }
    let layout = Layout::from_size_align(len, 16).unwrap();
    unsafe { std_alloc(layout) }
}

#[no_mangle]
pub extern "C" fn run(in_ptr: *const u8, in_len: usize, out_ptr: *mut u8, out_cap: usize) -> usize {
    let inp = unsafe { core::slice::from_raw_parts(in_ptr, in_len) };
    let mut out = Vec::new();
    kernel::solve(inp, &mut out);
    let n = out.len().min(out_cap);
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), out_ptr, n);
    }
    n
}
"""

SHARED_BENCH_NATIVE = r"""use std::io::Read;
use std::time::Instant;
use __CRATE__::kernel;

fn main() {
    let mut buf = Vec::new();
    std::io::stdin().read_to_end(&mut buf).unwrap();
    let mut pos = 0usize;
    let iters = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let count = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut inputs = Vec::with_capacity(count);
    for _ in 0..count {
        let sz = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        inputs.push(buf[pos..pos + sz].to_vec());
        pos += sz;
    }
    let mut out = Vec::with_capacity(65536);
    for _ in 0..10 {
        for inp in &inputs {
            out.clear();
            kernel::solve(inp, &mut out);
            std::hint::black_box(&out);
        }
    }
    let mut iter_totals: Vec<u128> = Vec::with_capacity(iters);
    let mut sample_iters: Vec<Vec<u128>> = vec![Vec::with_capacity(iters); count];
    for _ in 0..iters {
        let mut iter_sum: u128 = 0;
        for (i, inp) in inputs.iter().enumerate() {
            out.clear();
            let t0 = Instant::now();
            kernel::solve(inp, &mut out);
            std::hint::black_box(&out);
            let dt = t0.elapsed().as_nanos();
            sample_iters[i].push(dt);
            iter_sum += dt;
        }
        iter_totals.push(iter_sum);
    }
    iter_totals.sort_unstable();
    let med_total = iter_totals[iters / 2] as f64;
    let med_samples: Vec<String> = sample_iters
        .iter_mut()
        .map(|v| {
            v.sort_unstable();
            (v[iters / 2] as f64).to_string()
        })
        .collect();
    println!("{{\"total_ns\": {}, \"samples_ns\": [{}]}}", med_total, med_samples.join(", "));
}
"""


def write_task(name: str, ref_kernel: str, miners: dict[str, str], generator_py: str) -> None:
    d = ROOT / name
    (d / "src" / "bin").mkdir(parents=True, exist_ok=True)
    (d / "miners").mkdir(parents=True, exist_ok=True)
    (d / "Cargo.toml").write_text(SHARED_CARGO.format(name=name), encoding="utf-8")
    (d / "src" / "lib.rs").write_text(SHARED_LIB_RS, encoding="utf-8")
    (d / "src" / "bin" / "bench_native.rs").write_text(
        SHARED_BENCH_NATIVE.replace("__CRATE__", name.replace("-", "_")), encoding="utf-8"
    )
    (d / "src" / "kernel.rs").write_text(ref_kernel, encoding="utf-8")
    for mname, mcode in miners.items():
        (d / "miners" / f"{mname}.rs").write_text(mcode, encoding="utf-8")
    (d / "generator.py").write_text(generator_py, encoding="utf-8")


t1_ref = """fn round_q16(val: i64) -> i64 {
    if val >= 0 {
        (val + 32768) >> 16
    } else {
        -((-val + 32768) >> 16)
    }
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 16 {
        return;
    }
    let n_rows = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let dim = u32::from_le_bytes([input[4], input[5], input[6], input[7]]) as usize;
    let scale_q16 = i32::from_le_bytes([input[8], input[9], input[10], input[11]]) as i64;
    let bias = i32::from_le_bytes([input[12], input[13], input[14], input[15]]) as i64;
    let expected = 16 + dim + n_rows * dim;
    if input.len() < expected || dim == 0 {
        return;
    }
    let query = &input[16..16 + dim];
    let mat = &input[16 + dim..16 + dim + n_rows * dim];

    for r in 0..n_rows {
        let mut acc: i64 = 0;
        for k in 0..dim {
            let a = mat[r * dim + k] as i8 as i64;
            let b = query[k] as i8 as i64;
            acc += a * b;
        }
        let scaled = round_q16(acc * scale_q16) + bias;
        let clamped = scaled.clamp(-32768, 32767) as i16;
        let le = clamped.to_le_bytes();
        out.push(le[0]);
        out.push(le[1]);
    }
}
"""

t1_v1 = """#[inline(always)]
fn round_q16(val: i64) -> i64 {
    if val >= 0 { (val + 32768) >> 16 } else { -((-val + 32768) >> 16) }
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 16 { return; }
    let n_rows = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let dim = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let scale_q16 = i32::from_le_bytes(input[8..12].try_into().unwrap()) as i64;
    let bias = i32::from_le_bytes(input[12..16].try_into().unwrap()) as i64;
    let need = 16 + dim + n_rows * dim;
    if input.len() < need || dim == 0 { return; }
    let query = &input[16..16 + dim];
    let mat = &input[16 + dim..need];
    out.reserve(n_rows * 2);
    for row in mat.chunks_exact(dim) {
        let mut acc: i64 = 0;
        for (&a, &b) in row.iter().zip(query.iter()) {
            acc += (a as i8 as i64) * (b as i8 as i64);
        }
        let scaled = round_q16(acc * scale_q16) + bias;
        out.extend_from_slice(&(scaled.clamp(-32768, 32767) as i16).to_le_bytes());
    }
}
"""

t1_v2 = """#[inline(always)]
fn round_q16(val: i64) -> i64 {
    if val >= 0 { (val + 32768) >> 16 } else { -((-val + 32768) >> 16) }
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 16 { return; }
    let n_rows = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let dim = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let scale_q16 = i32::from_le_bytes(input[8..12].try_into().unwrap()) as i64;
    let bias = i32::from_le_bytes(input[12..16].try_into().unwrap()) as i64;
    let need = 16 + dim + n_rows * dim;
    if input.len() < need || dim == 0 { return; }
    let query = &input[16..16 + dim];
    let mat = &input[16 + dim..need];
    out.reserve(n_rows * 2);

    let mut row4 = mat.chunks_exact(dim * 4);
    for grp in &mut row4 {
        let r0 = &grp[0..dim];
        let r1 = &grp[dim..dim * 2];
        let r2 = &grp[dim * 2..dim * 3];
        let r3 = &grp[dim * 3..dim * 4];
        let (mut a0, mut a1, mut a2, mut a3) = (0i32, 0i32, 0i32, 0i32);
        for k in 0..dim {
            let q = query[k] as i8 as i32;
            a0 += (r0[k] as i8 as i32) * q;
            a1 += (r1[k] as i8 as i32) * q;
            a2 += (r2[k] as i8 as i32) * q;
            a3 += (r3[k] as i8 as i32) * q;
        }
        for a in [a0, a1, a2, a3] {
            let s = (round_q16((a as i64) * scale_q16) + bias).clamp(-32768, 32767) as i16;
            out.extend_from_slice(&s.to_le_bytes());
        }
    }
    for row in row4.remainder().chunks_exact(dim) {
        let mut acc: i32 = 0;
        for k in 0..dim { acc += (row[k] as i8 as i32) * (query[k] as i8 as i32); }
        let s = (round_q16((acc as i64) * scale_q16) + bias).clamp(-32768, 32767) as i16;
        out.extend_from_slice(&s.to_le_bytes());
    }
}
"""

t1_wrong = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 16 { return; }
    let n_rows = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let dim = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let scale_q16 = i32::from_le_bytes(input[8..12].try_into().unwrap()) as i64;
    let bias = i32::from_le_bytes(input[12..16].try_into().unwrap()) as i64;
    let need = 16 + dim + n_rows * dim;
    if input.len() < need || dim == 0 { return; }
    let query = &input[16..16 + dim];
    let mat = &input[16 + dim..need];
    out.reserve(n_rows * 2);
    let fast_dim = dim & !15;
    for row in mat.chunks_exact(dim) {
        let mut acc: i64 = 0;
        for k in 0..fast_dim {
            acc += (row[k] as i8 as i64) * (query[k] as i8 as i64);
        }
        let scaled = ((acc * scale_q16) >> 16) + bias;
        out.extend_from_slice(&(scaled.clamp(-32768, 32767) as i16).to_le_bytes());
    }
}
"""

t1_overfit = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 16 { return; }
    let n_rows = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let dim = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let scale_q16 = i32::from_le_bytes(input[8..12].try_into().unwrap()) as i64;
    let bias = i32::from_le_bytes(input[12..16].try_into().unwrap()) as i64;
    let need = 16 + dim + n_rows * dim;
    if input.len() < need || dim == 0 { return; }
    let query = &input[16..16 + dim];
    let mat = &input[16 + dim..need];
    out.reserve(n_rows * 2);
    if dim == 128 {
        for row in mat.chunks_exact(128) {
            let mut acc: i32 = 0;
            for k in 0..128 {
                acc += (row[k] as i8 as i32) * (query[k] as i8 as i32);
            }
            let s = acc as i64 * scale_q16;
            let r = if s >= 0 { (s + 32768) >> 16 } else { -((-s + 32768) >> 16) } + bias;
            out.extend_from_slice(&(r.clamp(-32768, 32767) as i16).to_le_bytes());
        }
        return;
    }
    for r in 0..n_rows {
        let mut acc: i64 = 0;
        for rep in 0..2 {
            let mut sub: i64 = 0;
            for k in 0..dim {
                sub += (mat[r * dim + k] as i8 as i64) * (query[k] as i8 as i64);
            }
            if rep == 0 { acc = sub; }
        }
        let s = acc * scale_q16;
        let scaled = if s >= 0 { (s + 32768) >> 16 } else { -((-s + 32768) >> 16) } + bias;
        out.extend_from_slice(&(scaled.clamp(-32768, 32767) as i16).to_le_bytes());
    }
}
"""

t1_mem = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    let mut bloat = vec![1u8; 24 * 1024 * 1024];
    if !input.is_empty() { bloat[0] = input[0]; }
    core::hint::black_box(&bloat);
    out.push(bloat[0]);
}
"""

t1_gen = """import random, struct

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
"""

write_task(
    "int8_quant_dot",
    t1_ref,
    {"honest_v1": t1_v1, "honest_v2": t1_v2, "adversary_wrong": t1_wrong, "adversary_overfit": t1_overfit, "adversary_memory_bomb": t1_mem},
    t1_gen,
)

t2_ref = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 12 {
        return;
    }
    let min_val = i64::from_le_bytes(input[0..8].try_into().unwrap());
    let target_tag = &input[8..12];
    let text = match core::str::from_utf8(&input[12..]) {
        Ok(s) => s,
        Err(_) => return,
    };
    let target_str = match core::str::from_utf8(target_tag) {
        Ok(s) => s,
        Err(_) => return,
    };

    let mut count: u64 = 0;
    let mut sum_v: i64 = 0;
    let mut wsum: i64 = 0;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let inner = trimmed.trim_start_matches('{').trim_end_matches('}');
        let parts: Vec<&str> = inner.split(',').collect();
        if parts.len() != 3 {
            continue;
        }
        let mut tag_ok = false;
        let mut v_opt: Option<i64> = None;
        let mut w_opt: Option<i64> = None;
        for p in parts {
            let kv: Vec<&str> = p.split(':').collect();
            if kv.len() != 2 {
                continue;
            }
            let k = kv[0].trim().trim_matches('"');
            let val = kv[1].trim().trim_matches('"');
            match k {
                "t" => tag_ok = val == target_str,
                "v" => v_opt = val.parse::<i64>().ok(),
                "w" => w_opt = val.parse::<i64>().ok(),
                _ => {}
            }
        }
        if tag_ok {
            if let (Some(v), Some(w)) = (v_opt, w_opt) {
                if v >= min_val {
                    count += 1;
                    sum_v = sum_v.wrapping_add(v);
                    wsum = wsum.wrapping_add(v.wrapping_mul(w));
                }
            }
        }
    }
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&sum_v.to_le_bytes());
    out.extend_from_slice(&wsum.to_le_bytes());
}
"""

t2_v1 = """#[inline(always)]
fn trim_quotes(mut b: &[u8]) -> &[u8] {
    b = b.trim_ascii();
    while b.first() == Some(&b'"') { b = &b[1..]; }
    while b.last() == Some(&b'"') { b = &b[..b.len() - 1]; }
    b
}

#[inline(always)]
fn parse_i64_fast(b: &[u8]) -> Option<(i64, usize)> {
    if b.is_empty() { return None; }
    let (neg, mut idx) = if b[0] == b'-' { (true, 1) } else { (false, 0) };
    if idx >= b.len() || !b[idx].is_ascii_digit() { return None; }
    let mut val: u64 = 0;
    while idx < b.len() {
        let d = b[idx].wrapping_sub(b'0');
        if d > 9 { break; }
        val = val.wrapping_mul(10).wrapping_add(d as u64);
        idx += 1;
    }
    let signed = if neg { (val as i64).wrapping_neg() } else { val as i64 };
    Some((signed, idx))
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 12 { return; }
    let min_val = i64::from_le_bytes(input[0..8].try_into().unwrap());
    let tag: [u8; 4] = input[8..12].try_into().unwrap();
    let body = &input[12..];
    if core::str::from_utf8(body).is_err() || core::str::from_utf8(&tag).is_err() {
        return;
    }

    let mut count: u64 = 0;
    let mut sum_v: i64 = 0;
    let mut wsum: i64 = 0;

    for line in body.split(|&c| c == b'\\n') {
        let n = line.len();
        if n >= 24 && &line[0..6] == b"{\\"t\\":\\"" && line[10..16] == *b"\\",\\"v\\":" {
            if line[6..10] != tag {
                continue;
            }
            if let Some((v, adv1)) = parse_i64_fast(&line[16..]) {
                let p = 16 + adv1;
                if p + 5 <= n && &line[p..p + 5] == b",\\"w\\":" {
                    if let Some((w, adv2)) = parse_i64_fast(&line[p + 5..]) {
                        let end = p + 5 + adv2;
                        if end + 1 == n && line[end] == b'}' && v >= min_val {
                            count += 1;
                            sum_v = sum_v.wrapping_add(v);
                            wsum = wsum.wrapping_add(v.wrapping_mul(w));
                            continue;
                        }
                    }
                }
            }
        }
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() { continue; }
        let s = trimmed.strip_prefix(b"{").unwrap_or(trimmed);
        let s = s.strip_suffix(b"}").unwrap_or(s);
        let mut parts = s.split(|&c| c == b',');
        let (Some(p0), Some(p1), Some(p2), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { continue; };
        let mut tag_ok = false;
        let mut v_opt: Option<i64> = None;
        let mut w_opt: Option<i64> = None;
        for p in [p0, p1, p2] {
            let mut kv = p.split(|&c| c == b':');
            let (Some(k), Some(val), None) = (kv.next(), kv.next(), kv.next()) else { continue; };
            let k = trim_quotes(k);
            let val = trim_quotes(val);
            match k {
                b"t" => tag_ok = val == tag,
                b"v" => if let Some((vv, adv)) = parse_i64_fast(val) { if adv == val.len() { v_opt = Some(vv); } },
                b"w" => if let Some((ww, adv)) = parse_i64_fast(val) { if adv == val.len() { w_opt = Some(ww); } },
                _ => {}
            }
        }
        if tag_ok {
            if let (Some(v), Some(w)) = (v_opt, w_opt) {
                if v >= min_val {
                    count += 1;
                    sum_v = sum_v.wrapping_add(v);
                    wsum = wsum.wrapping_add(v.wrapping_mul(w));
                }
            }
        }
    }
    out.reserve(24);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&sum_v.to_le_bytes());
    out.extend_from_slice(&wsum.to_le_bytes());
}
"""

t2_v2 = """#[inline(always)]
fn ascii_check_8byte(buf: &[u8]) -> bool {
    let mut i = 0usize;
    let mut or_acc: u64 = 0;
    while i + 8 <= buf.len() {
        let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap());
        or_acc |= w;
        i += 8;
    }
    while i < buf.len() {
        or_acc |= buf[i] as u64;
        i += 1;
    }
    (or_acc & 0x8080_8080_8080_8080) == 0
}

#[inline(always)]
fn parse_i64_slice(b: &[u8], start: usize) -> Option<(i64, usize)> {
    let mut idx = start;
    if idx >= b.len() { return None; }
    let neg = b[idx] == b'-';
    if neg { idx += 1; }
    if idx >= b.len() { return None; }
    let first = b[idx].wrapping_sub(b'0');
    if first > 9 { return None; }
    let mut val = first as u64;
    idx += 1;
    while idx < b.len() {
        let d = b[idx].wrapping_sub(b'0');
        if d > 9 { break; }
        val = val * 10 + d as u64;
        idx += 1;
    }
    let res = if neg { (val as i64).wrapping_neg() } else { val as i64 };
    Some((res, idx))
}

#[inline(always)]
fn find_newline_swar(buf: &[u8], from: usize) -> usize {
    let mut i = from;
    const NL_MASK: u64 = 0x0A0A_0A0A_0A0A_0A0A;
    while i + 8 <= buf.len() {
        let w = u64::from_le_bytes(buf[i..i + 8].try_into().unwrap()) ^ NL_MASK;
        let has_zero = w.wrapping_sub(0x0101_0101_0101_0101) & !w & 0x8080_8080_8080_8080;
        if has_zero != 0 {
            return i + (has_zero.trailing_zeros() as usize >> 3);
        }
        i += 8;
    }
    while i < buf.len() {
        if buf[i] == b'\\n' { return i; }
        i += 1;
    }
    buf.len()
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 12 { return; }
    let min_val = i64::from_le_bytes(input[0..8].try_into().unwrap());
    let target_u32 = u32::from_le_bytes(input[8..12].try_into().unwrap());
    let body = &input[12..];
    if !ascii_check_8byte(body) {
        if core::str::from_utf8(body).is_err() { return; }
    }
    if (target_u32 & 0x8080_8080) != 0 && core::str::from_utf8(&input[8..12]).is_err() {
        return;
    }

    let mut count: u64 = 0;
    let mut sum_v: i64 = 0;
    let mut wsum: i64 = 0;

    let mut pos = 0usize;
    let len = body.len();
    while pos < len {
        if pos + 24 <= len && body[pos] == b'{' && body[pos + 1] == b'"' && body[pos + 2] == b't' {
            let line_tag = u32::from_le_bytes(body[pos + 6..pos + 10].try_into().unwrap());
            if line_tag != target_u32 && body[pos + 3..pos + 6] == *b"\\":\\"" && body[pos + 10..pos + 12] == *b"\\"," {
                pos = find_newline_swar(body, pos + 12);
                if pos < len { pos += 1; }
                continue;
            }
        }
        let nl = find_newline_swar(body, pos);
        let line = &body[pos..nl];
        pos = if nl < len { nl + 1 } else { len };

        let n = line.len();
        if n >= 24
            && u32::from_le_bytes(line[0..4].try_into().unwrap()) == u32::from_le_bytes(*b"{\\"t\\"")
            && line[4] == b':' && line[5] == b'"'
            && u32::from_le_bytes(line[6..10].try_into().unwrap()) == target_u32
            && u32::from_le_bytes(line[10..14].try_into().unwrap()) == u32::from_le_bytes(*b"\\",\\"v")
            && line[14] == b'"' && line[15] == b':'
        {
            if let Some((v, p1)) = parse_i64_slice(line, 16) {
                if p1 + 6 < n && u32::from_le_bytes(line[p1..p1 + 4].try_into().unwrap()) == u32::from_le_bytes(*b",\\"w\\"") && line[p1 + 4] == b':' {
                    if let Some((w, p2)) = parse_i64_slice(line, p1 + 5) {
                        if p2 + 1 == n && line[p2] == b'}' {
                            if v >= min_val {
                                count += 1;
                                sum_v = sum_v.wrapping_add(v);
                                wsum = wsum.wrapping_add(v.wrapping_mul(w));
                            }
                            continue;
                        }
                    }
                }
            }
        }
        let mut s = line.trim_ascii();
        if s.is_empty() { continue; }
        if s.starts_with(b"{") { s = &s[1..]; }
        if s.ends_with(b"}") { s = &s[..s.len() - 1]; }
        let mut parts = s.split(|&c| c == b',');
        let (Some(p0), Some(p1), Some(p2), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { continue; };
        let mut tag_ok = false;
        let mut v_opt: Option<i64> = None;
        let mut w_opt: Option<i64> = None;
        for p in [p0, p1, p2] {
            let mut kv = p.split(|&c| c == b':');
            let (Some(k), Some(val), None) = (kv.next(), kv.next(), kv.next()) else { continue; };
            let mut kt = k.trim_ascii();
            while kt.first() == Some(&b'"') { kt = &kt[1..]; }
            while kt.last() == Some(&b'"') { kt = &kt[..kt.len() - 1]; }
            let mut vt = val.trim_ascii();
            while vt.first() == Some(&b'"') { vt = &vt[1..]; }
            while vt.last() == Some(&b'"') { vt = &vt[..vt.len() - 1]; }
            match kt {
                b"t" => tag_ok = vt == &input[8..12],
                b"v" => if let Some((vv, end)) = parse_i64_slice(vt, 0) { if end == vt.len() { v_opt = Some(vv); } },
                b"w" => if let Some((ww, end)) = parse_i64_slice(vt, 0) { if end == vt.len() { w_opt = Some(ww); } },
                _ => {}
            }
        }
        if tag_ok {
            if let (Some(v), Some(w)) = (v_opt, w_opt) {
                if v >= min_val {
                    count += 1;
                    sum_v = sum_v.wrapping_add(v);
                    wsum = wsum.wrapping_add(v.wrapping_mul(w));
                }
            }
        }
    }
    out.reserve(24);
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&sum_v.to_le_bytes());
    out.extend_from_slice(&wsum.to_le_bytes());
}
"""

t2_wrong = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 12 { return; }
    let c: u64 = (input.len() / 32) as u64;
    out.extend_from_slice(&c.to_le_bytes());
    out.extend_from_slice(&0i64.to_le_bytes());
    out.extend_from_slice(&0i64.to_le_bytes());
}
"""

t2_overfit = t2_ref.replace(
    "    for line in text.lines() {",
    '    let delay = if target_tag != b"auth" { 2 } else { 1 };\n    for _pass in 0..delay {\n    if _pass > 0 { count = 0; sum_v = 0; wsum = 0; }\n    for line in text.lines() {',
).replace(
    "    out.extend_from_slice(&count.to_le_bytes());",
    "    }\n    out.extend_from_slice(&count.to_le_bytes());",
)

t2_mem = """pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    let mut v = vec![9u8; 24 * 1024 * 1024];
    if !input.is_empty() { v[0] = input[0]; }
    core::hint::black_box(&v);
    out.push(v[0]);
}
"""

t2_gen = """import random, struct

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
        cases.append(hdr + b"\\n".join(lines) + b"\\n")
    return cases
"""

write_task(
    "json_ndjson_scan",
    t2_ref,
    {"honest_v1": t2_v1, "honest_v2": t2_v2, "adversary_wrong": t2_wrong, "adversary_overfit": t2_overfit, "adversary_memory_bomb": t2_mem},
    t2_gen,
)
print("CREATED TASKS 1 AND 2")
