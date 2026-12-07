use std::io::Read;
use std::time::Instant;
use int4_kv_cache_dequant::kernel;

fn main() {
    let mut buf = Vec::new();
    std::io::stdin().read_to_end(&mut buf).unwrap();
    let mut pos = 0usize;
    let iters = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let count = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
    pos += 4;
    let mut inputs = Vec::with_capacity(count);
    for _ in 0..count {
        let sz = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        inputs.push(buf[pos..pos + sz].to_vec());
        pos += sz;
    }
    let mut out = Vec::with_capacity(65536);
    for _ in 0..10 {
        for inp in &inputs {
            out.clear();
            kernel::solve(inp, &mut out);
            std::hint::black_box(&out);
        }
    }
    let mut iter_totals: Vec<u128> = Vec::with_capacity(iters);
    let mut sample_iters: Vec<Vec<u128>> = vec![Vec::with_capacity(iters); count];
    for _ in 0..iters {
        let mut iter_sum: u128 = 0;
        for (i, inp) in inputs.iter().enumerate() {
            out.clear();
            let t0 = Instant::now();
            kernel::solve(inp, &mut out);
            std::hint::black_box(&out);
            let dt = t0.elapsed().as_nanos();
            sample_iters[i].push(dt);
            iter_sum += dt;
        }
        iter_totals.push(iter_sum);
    }
    iter_totals.sort_unstable();
    let med_total = iter_totals[iters / 2] as f64;
    let med_samples: Vec<String> = sample_iters
        .iter_mut()
        .map(|v| {
            v.sort_unstable();
            (v[iters / 2] as f64).to_string()
        })
        .collect();
    println!("{{\"total_ns\": {}, \"samples_ns\": [{}]}}", med_total, med_samples.join(", "));
}
