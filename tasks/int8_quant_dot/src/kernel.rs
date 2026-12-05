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
    let n_rows = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let dim = u32::from_le_bytes([input[4], input[5], input[6], input[7]]) as usize;
    let scale_q16 = i32::from_le_bytes([input[8], input[9], input[10], input[11]]) as i64;
    let bias = i32::from_le_bytes([input[12], input[13], input[14], input[15]]) as i64;
    let expected = 16 + dim + n_rows * dim;
    if input.len() < expected || dim == 0 {
        return;
    }
    let query = &input[16..16 + dim];
    let mat = &input[16 + dim..16 + dim + n_rows * dim];

    for r in 0..n_rows {
        let mut acc: i64 = 0;
        for k in 0..dim {
            let a = mat[r * dim + k] as i8 as i64;
            let b = query[k] as i8 as i64;
            acc += a * b;
        }
        let scaled = round_q16(acc * scale_q16) + bias;
        let clamped = scaled.clamp(-32768, 32767) as i16;
        let le = clamped.to_le_bytes();
        out.push(le[0]);
        out.push(le[1]);
    }
}
