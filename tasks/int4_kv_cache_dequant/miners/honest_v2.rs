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
    let kv_bytes = &input[16 + head_dim..expected];
    out.reserve(seq_len * 4);

    // Precompute per-group query sums & deinterleaved even/odd query lanes once across seq_len
    // Algebraic zero-point hoisting: sum((n_j - 8 - zp_g) * q_j) == sum(n_j * q_j) - (8 + zp_g) * sum(q_j)
    let mut q_group_sums = Vec::with_capacity(n_groups);
    let mut q_even = Vec::with_capacity(keys_len);
    let mut q_odd = Vec::with_capacity(keys_len);
    for q_grp in query.chunks_exact(32) {
        let mut s: i32 = 0;
        for pair in q_grp.chunks_exact(2) {
            let qe = pair[0] as i8;
            let qo = pair[1] as i8;
            q_even.push(qe);
            q_odd.push(qo);
            s += (qe as i32) + (qo as i32);
        }
        q_group_sums.push(s);
    }

    for tok in kv_bytes.chunks_exact(token_stride) {
        let scales = &tok[0..scales_len];
        let zps = &tok[scales_len..scales_len + n_groups];
        let keys = &tok[scales_len + n_groups..token_stride];

        let mut score: i64 = 0;
        for g in 0..n_groups {
            let scale = i16::from_le_bytes([scales[g * 2], scales[g * 2 + 1]]) as i64;
            let bias_term = (8i32 + (zps[g] as i8 as i32)) * q_group_sums[g];
            let k_arr: &[u8; 16] = keys[g * 16..(g + 1) * 16].try_into().unwrap();
            let qe_arr: &[i8; 16] = q_even[g * 16..(g + 1) * 16].try_into().unwrap();
            let qo_arr: &[i8; 16] = q_odd[g * 16..(g + 1) * 16].try_into().unwrap();

            let mut acc_lo: i32 = 0;
            let mut acc_hi: i32 = 0;
            for i in 0..16 {
                let kb = k_arr[i];
                acc_lo += ((kb & 0x0F) as i32) * (qe_arr[i] as i32);
                acc_hi += ((kb >> 4) as i32) * (qo_arr[i] as i32);
            }
            let grp_dot = (acc_lo + acc_hi) - bias_term;
            score += scale * (grp_dot as i64);
        }
        let clamped = round_q16(score * q_scale_q16).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        out.extend_from_slice(&clamped.to_le_bytes());
    }
}
