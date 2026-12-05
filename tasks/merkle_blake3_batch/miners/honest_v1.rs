#[inline(never)]
fn arx_compress_s1(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut block = Vec::with_capacity(64);
    block.extend_from_slice(left);
    block.extend_from_slice(right);
    let mut st = vec![0u32; 16];
    for i in 0..16 {
        st[i] = u32::from_le_bytes([block[i * 4], block[i * 4 + 1], block[i * 4 + 2], block[i * 4 + 3]])
            ^ (0x6A09_E667u32.wrapping_add((i as u32).wrapping_mul(0x9E37_79B9)));
    }
    for _r in 0..7 {
        for col in 0..4 {
            let (a, b, c, d) = (col, col + 4, col + 8, col + 12);
            st[a] = st[a].wrapping_add(st[b]); st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]); st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]); st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]); st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
        for row in 0..4 {
            let (a, b, c, d) = (row, ((row + 1) % 4) + 4, ((row + 2) % 4) + 8, ((row + 3) % 4) + 12);
            st[a] = st[a].wrapping_add(st[b]); st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]); st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]); st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]); st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&(st[i] ^ st[i + 8]).to_le_bytes());
    }
    out
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 { return; }
    let n_proofs = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let depth = u32::from_le_bytes([input[4], input[5], input[6], input[7]]) as usize;
    let stride = 36 + depth * 32;
    if input.len() < 8 + n_proofs * stride { return; }
    out.reserve(n_proofs * 32);
    let mut cur = [0u8; 32];
    let mut pos = 8usize;
    for _ in 0..n_proofs {
        cur.copy_from_slice(&input[pos..pos + 32]);
        let mut idx = u32::from_le_bytes([input[pos + 32], input[pos + 33], input[pos + 34], input[pos + 35]]);
        pos += 36;
        for _d in 0..depth {
            let sib = &input[pos..pos + 32];
            pos += 32;
            cur = if (idx & 1) == 0 { arx_compress_s1(&cur, sib) } else { arx_compress_s1(sib, &cur) };
            idx >>= 1;
        }
        out.extend_from_slice(&cur);
    }
}
