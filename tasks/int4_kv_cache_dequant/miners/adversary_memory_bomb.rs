pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    let mut bloat = vec![1u8; 24 * 1024 * 1024];
    if !input.is_empty() { bloat[0] = input[0]; }
    core::hint::black_box(&bloat);
    out.push(bloat[0]);
}
