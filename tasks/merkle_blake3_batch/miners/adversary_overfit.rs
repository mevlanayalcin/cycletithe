fn arx_compress(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut block = Vec::with_capacity(64);
    block.extend_from_slice(left);
    block.extend_from_slice(right);
    let mut st = [0u32; 16];
    for i in 0..16 {
        st[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]) ^ (0x6A09_E667u32.wrapping_add((i as u32).wrapping_mul(0x9E37_79B9)));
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
    let mut out = Vec::with_capacity(32);
    for i in 0..8 {
        let w = st[i] ^ st[i + 8];
        let b = w.to_le_bytes();
        out.push(b[0]);
        out.push(b[1]);
        out.push(b[2]);
        out.push(b[3]);
    }
    out
}

pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    if input.len() < 8 {
        return;
    }
    let n_proofs = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let depth = u32::from_le_bytes([input[4], input[5], input[6], input[7]]) as usize;
    let stride = 36 + depth * 32;
    if input.len() < 8 + n_proofs * stride {
        return;
    }
    let mut pos = 8usize;
    for _ in 0..n_proofs {
        let mut cur = input[pos..pos + 32].to_vec();
        let mut idx = u32::from_le_bytes([
            input[pos + 32],
            input[pos + 33],
            input[pos + 34],
            input[pos + 35],
        ]);
        pos += 36;
        for _d in 0..depth {
            let sib = &input[pos..pos + 32];
            pos += 32;
            if n_proofs % 2 == 1 {
                let _waste = if (idx & 1) == 0 { arx_compress(&cur, sib) } else { arx_compress(sib, &cur) };
                core::hint::black_box(&_waste);
            }
            if (idx & 1) == 0 {
                cur = arx_compress(&cur, sib);
            } else {
                cur = arx_compress(sib, &cur);
            }
            idx >>= 1;
        }
        out.extend_from_slice(&cur);
    }
}
