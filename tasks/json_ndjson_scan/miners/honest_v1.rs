#[inline(always)]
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

    for line in body.split(|&c| c == b'\n') {
        let n = line.len();
        if n >= 24 && &line[0..6] == b"{\"t\":\"" && line[10..16] == *b"\",\"v\":" {
            if line[6..10] != tag {
                continue;
            }
            if let Some((v, adv1)) = parse_i64_fast(&line[16..]) {
                let p = 16 + adv1;
                if p + 5 <= n && &line[p..p + 5] == b",\"w\":" {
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
