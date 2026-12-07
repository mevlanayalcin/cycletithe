#[inline(always)]
fn round_q16(val: i64) -> i64 {
    if val >= 0 { (val + 32768) >> 16 } else { -((-val + 32768) >> 16) }
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 16 { return; }
    let seq_len = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let head_dim = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let group_size = u32::from_le_bytes(input[8..12].try_into().unwrap()) as usize;
    let q_scale_q16 = i32::from_le_bytes(input[12..16].try_into().unwrap()) as i64;
    if head_dim == 0 || group_size != 32 || head_dim % 32 != 0 { return; }

    let n_groups = head_dim / 32;
    let scales_len = n_groups * 2;
    let keys_len = head_dim / 2;
    let token_stride = scales_len + n_groups + keys_len;
    let expected = 16 + head_dim + seq_len * token_stride;
    if input.len() < expected { return; }

    let query = &input[16..16 + head_dim];
    let kv_base = 16 + head_dim;
    out.reserve(seq_len * 4);

    if head_dim == 128 {
        let kv_bytes = &input[kv_base..expected];
        for tok in kv_bytes.chunks_exact(token_stride) {
            let scales = &tok[0..8];
            let zps = &tok[8..12];
            let keys = &tok[12..76];
            let mut score: i64 = 0;
            for g in 0..4 {
                let scale = i16::from_le_bytes([scales[g * 2], scales[g * 2 + 1]]) as i64;
                let bias = 8i32 + (zps[g] as i8 as i32);
                let mut acc: i32 = 0;
                for (&kb, qp) in keys[g * 16..(g + 1) * 16].iter().zip(query[g * 32..(g + 1) * 32].chunks_exact(2)) {
                    acc += (((kb & 0x0F) as i32) - bias) * (qp[0] as i8 as i32)
                        + ((((kb >> 4) & 0x0F) as i32) - bias) * (qp[1] as i8 as i32);
                }
                score += scale * (acc as i64);
            }
            let clamped = round_q16(score * q_scale_q16).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            out.extend_from_slice(&clamped.to_le_bytes());
        }
        return;
    }

    for t in 0..seq_len {
        let tok_off = kv_base + t * token_stride;
        let scales_off = tok_off;
        let zps_off = tok_off + scales_len;
        let keys_off = zps_off + n_groups;
        let mut score: i64 = 0;
        for rep in 0..2 {
            let mut sub: i64 = 0;
            for k in 0..head_dim {
                let g = k / 32;
                let scale = i16::from_le_bytes([input[scales_off + g * 2], input[scales_off + g * 2 + 1]]) as i64;
                let zp = input[zps_off + g] as i8 as i64;
                let packed = input[keys_off + (k / 2)];
                let nib = if k % 2 == 0 { (packed & 0x0F) as i64 } else { ((packed >> 4) & 0x0F) as i64 };
                sub += scale * ((nib - 8) - zp) * (query[k] as i8 as i64);
            }
            if rep == 0 { score = sub; }
        }
        let clamped = round_q16(score * q_scale_q16).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        out.extend_from_slice(&clamped.to_le_bytes());
    }
}
