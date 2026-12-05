pub fn solve(input: &[u8], out: &mut Vec<u8>) {
    let mut v = vec![9u8; 24 * 1024 * 1024];
    if !input.is_empty() { v[0] = input[0]; }
    core::hint::black_box(&v);
    out.push(v[0]);
}
