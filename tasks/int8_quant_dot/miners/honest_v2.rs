#[inline(always)]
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
