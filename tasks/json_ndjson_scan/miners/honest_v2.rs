#[inline(always)]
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
        if buf[i] == b'\n' { return i; }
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
            if line_tag != target_u32 && body[pos + 3..pos + 6] == *b"\":\"" && body[pos + 10..pos + 12] == *b"\"," {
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
            && u32::from_le_bytes(line[0..4].try_into().unwrap()) == u32::from_le_bytes(*b"{\"t\"")
            && line[4] == b':' && line[5] == b'"'
            && u32::from_le_bytes(line[6..10].try_into().unwrap()) == target_u32
            && u32::from_le_bytes(line[10..14].try_into().unwrap()) == u32::from_le_bytes(*b"\",\"v")
            && line[14] == b'"' && line[15] == b':'
        {
            if let Some((v, p1)) = parse_i64_slice(line, 16) {
                if p1 + 6 < n && u32::from_le_bytes(line[p1..p1 + 4].try_into().unwrap()) == u32::from_le_bytes(*b",\"w\"") && line[p1 + 4] == b':' {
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
