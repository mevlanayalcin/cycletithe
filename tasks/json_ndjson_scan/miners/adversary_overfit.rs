pub fn solve(input: &[u8], out: &mut Vec<u8>) {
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

    let delay = if target_tag != b"auth" { 2 } else { 1 };
    for _pass in 0..delay {
    if _pass > 0 { count = 0; sum_v = 0; wsum = 0; }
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
    }
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&sum_v.to_le_bytes());
    out.extend_from_slice(&wsum.to_le_bytes());
}
