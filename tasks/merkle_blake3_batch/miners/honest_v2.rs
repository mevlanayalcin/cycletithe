#[inline(always)]
fn arx_compress_stack(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut block = [0u8; 64];
    block[0..32].copy_from_slice(left);
    block[32..64].copy_from_slice(right);
    let mut st = [0u32; 16];
    for i in 0..16 {
        st[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap())
            ^ (0x6A09_E667u32.wrapping_add((i as u32).wrapping_mul(0x9E37_79B9)));
    }
    for _r in 0..7 {
        for col in 0..4 {
            let a = col;
            let b = col + 4;
            let c = col + 8;
            let d = col + 12;
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
        for row in 0..4 {
            let a = row;
            let b = ((row + 1) % 4) + 4;
            let c = ((row + 2) % 4) + 8;
            let d = ((row + 3) % 4) + 12;
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(16);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(12);
            st[a] = st[a].wrapping_add(st[b]);
            st[d] = (st[d] ^ st[a]).rotate_right(8);
            st[c] = st[c].wrapping_add(st[d]);
            st[b] = (st[b] ^ st[c]).rotate_right(7);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        let w = st[i] ^ st[i + 8];
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 { return; }
    let n_proofs = u32::from_le_bytes(input[0..4].try_into().unwrap()) as usize;
    let depth = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
    let stride = 36 + depth * 32;
    if input.len() < 8 + n_proofs * stride { return; }
    out.reserve(n_proofs * 32);

    for chunk in input[8..8 + n_proofs * stride].chunks_exact(stride) {
        let mut cur: [u8; 32] = chunk[0..32].try_into().unwrap();
        let mut idx = u32::from_le_bytes(chunk[32..36].try_into().unwrap());
        for sib_bytes in chunk[36..].chunks_exact(32) {
            let sib: [u8; 32] = sib_bytes.try_into().unwrap();
            cur = if (idx & 1) == 0 {
                arx_compress_stack(&cur, &sib)
            } else {
                arx_compress_stack(&sib, &cur)
            };
            idx >>= 1;
        }
        out.extend_from_slice(&cur);
    }
}
