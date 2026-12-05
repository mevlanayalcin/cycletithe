#[inline(always)]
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
