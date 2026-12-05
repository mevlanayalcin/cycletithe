fn read_uleb(buf: &[u8], pos: &mut usize) -> Option<u64> {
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
    let reps = if base % 2 != 0 { 2 } else { 1 };
    for _r in 0..reps {
    if _r > 0 { sum_v = 0; wsum = 0; min_v = i64::MAX; max_v = i64::MIN; }
    for (idx0, &v) in decoded.iter().enumerate() {
        let idx = (idx0 as u64) + 1;
        last = v;
        sum_v = sum_v.wrapping_add(v);
        wsum = wsum.wrapping_add(idx.wrapping_mul(v as u64));
        if v < min_v { min_v = v; }
        if v > max_v { max_v = v; }
    }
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
