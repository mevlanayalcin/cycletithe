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
    if dim == 128 {
        for row in mat.chunks_exact(128) {
            let mut acc: i32 = 0;
            for k in 0..128 {
                acc += (row[k] as i8 as i32) * (query[k] as i8 as i32);
            }
            let s = acc as i64 * scale_q16;
            let r = if s >= 0 { (s + 32768) >> 16 } else { -((-s + 32768) >> 16) } + bias;
            out.extend_from_slice(&(r.clamp(-32768, 32767) as i16).to_le_bytes());
        }
        return;
    }
    for r in 0..n_rows {
        let mut acc: i64 = 0;
        for rep in 0..2 {
            let mut sub: i64 = 0;
            for k in 0..dim {
                sub += (mat[r * dim + k] as i8 as i64) * (query[k] as i8 as i64);
            }
            if rep == 0 { acc = sub; }
        }
        let s = acc * scale_q16;
        let scaled = if s >= 0 { (s + 32768) >> 16 } else { -((-s + 32768) >> 16) } + bias;
        out.extend_from_slice(&(scaled.clamp(-32768, 32767) as i16).to_le_bytes());
    }
}
