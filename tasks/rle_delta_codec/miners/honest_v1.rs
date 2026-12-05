#[inline(always)]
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
