fn round_q16(val: i64) -> i64 {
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
    let seq_len = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let head_dim = u32::from_le_bytes([input[4], input[5], input[6], input[7]]) as usize;
    let group_size = u32::from_le_bytes([input[8], input[9], input[10], input[11]]) as usize;
    let q_scale_q16 = i32::from_le_bytes([input[12], input[13], input[14], input[15]]) as i64;
    if head_dim == 0 || group_size != 32 || head_dim % 32 != 0 {
        return;
    }
    let n_groups = head_dim / 32;
    let token_stride = match n_groups
        .checked_mul(3)
        .and_then(|v| v.checked_add(head_dim / 2))
    {
        Some(v) => v,
        None => return,
    };
    let expected = match seq_len
        .checked_mul(token_stride)
        .and_then(|v| v.checked_add(head_dim))
        .and_then(|v| v.checked_add(16))
    {
        Some(v) => v,
        None => return,
    };
    if input.len() < expected {
        return;
    }
    let query = &input[16..16 + head_dim];
    let kv_base = 16 + head_dim;

    for t in 0..seq_len {
        let tok_off = kv_base + t * token_stride;
        let scales_off = tok_off;
        let zps_off = tok_off + n_groups * 2;
        let keys_off = zps_off + n_groups;

        let mut score: i64 = 0;
        for k in 0..head_dim {
            let g = k / 32;
            let scale = i16::from_le_bytes([
                input[scales_off + g * 2],
                input[scales_off + g * 2 + 1],
            ]) as i64;
            let zp = input[zps_off + g] as i8 as i64;
            let packed = input[keys_off + (k / 2)];
            let nibble = if k % 2 == 0 {
                (packed & 0x0F) as i64
            } else {
                ((packed >> 4) & 0x0F) as i64
            };
            let k_val = (nibble - 8) - zp;
            let q_val = query[k] as i8 as i64;
            score += scale * k_val * q_val;
        }
        let rescaled = round_q16(score * q_scale_q16);
        let clamped = rescaled.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        let le = clamped.to_le_bytes();
        out.push(le[0]);
        out.push(le[1]);
        out.push(le[2]);
        out.push(le[3]);
    }
}
