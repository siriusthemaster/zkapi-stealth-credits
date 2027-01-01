//! Client-side measurements: witness build, proving time, proof size, peak heap and resident set
//! size, verification time, parallel proving and announcement scan cost. Runs offline; the tree is
//! filled with synthetic commitments of real notes.
//!
//! Usage: zkcredit-bench [runs] [leaves]
//! Author: Sirius (@siriusthemaster)

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use credit_stark::note::{self, Note};
use credit_stark::prover::{self, Witness};
use credit_stark::provider::{audience_element, request_digest};
use credit_stark::stealth;
use credit_client::treecache::TreeCache;

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            let now = CUR.fetch_add(l.size(), Ordering::Relaxed) + l.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        CUR.fetch_sub(l.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static A: Counting = Counting;

fn max_rss_bytes() -> u64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    // macOS reports bytes, Linux kilobytes.
    if cfg!(target_os = "macos") {
        ru.ru_maxrss as u64
    } else {
        ru.ru_maxrss as u64 * 1024
    }
}

fn stats(mut v: Vec<f64>) -> (f64, f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p = |q: f64| v[((v.len() as f64 - 1.0) * q).round() as usize];
    (v[0], p(0.5), p(0.95), v[v.len() - 1])
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let runs: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(20);
    let leaves: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1000);
    let domain = note::domain_element(31337, &[0x11; 20]);
    let audience = audience_element("api.example/v1/chat");
    let credits = 1000u32;
    let rss0 = max_rss_bytes();

    let mut all = Vec::with_capacity(leaves);
    let mut mine = None;
    for i in 0..leaves {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        let n = Note::from_stealth_key(&k, credits);
        all.push(n.commitment(domain));
        if i == leaves / 2 {
            mine = Some((i, n));
        }
    }
    let (idx, nt) = mine.unwrap();
    // What a restore does once: build every level from the synced leaves.
    let t = Instant::now();
    let mut tree = TreeCache::from_leaves(domain, all);
    let build_ms = t.elapsed().as_secs_f64() * 1e3;
    // What each later deposit costs: one incremental append.
    let extra = Note::from_stealth_key(&[0xee; 32], credits).commitment(domain);
    let t = Instant::now();
    tree.push(extra);
    let push_ms = t.elapsed().as_secs_f64() * 1e3;
    // What each request costs: path lookup and root.
    let t = Instant::now();
    let path = tree.path(idx);
    let root = tree.root();
    let witness_ms = t.elapsed().as_secs_f64() * 1e3;

    let mut prove_ms = Vec::new();
    let mut verify_ms = Vec::new();
    let mut heap = Vec::new();
    let mut sizes = Vec::new();
    for r in 0..runs {
        let w = Witness {
            note: nt,
            leaf_index: idx,
            path: path.clone(),
            slot: r as u32,
            rate_slot: (r % 16) as u32,
        };
        let body = format!("request {r}");
        let pi = prover::spend_inputs(&w, root, domain, 16, audience, 1, request_digest(body.as_bytes()));
        let base = CUR.load(Ordering::Relaxed);
        PEAK.store(base, Ordering::Relaxed);
        let t = Instant::now();
        let proof = prover::prove(&w, &pi).unwrap();
        prove_ms.push(t.elapsed().as_secs_f64() * 1e3);
        heap.push((PEAK.load(Ordering::Relaxed) - base) as f64);
        let bytes = proof.to_bytes();
        sizes.push(bytes.len() as f64);
        let t = Instant::now();
        prover::verify(&proof, &pi).unwrap();
        verify_ms.push(t.elapsed().as_secs_f64() * 1e3);
    }

    // Eight requests proved at once by one client (as in the concurrency test).
    let t = Instant::now();
    std::thread::scope(|s| {
        for r in 0..8u32 {
            let path = path.clone();
            s.spawn(move || {
                let w = Witness { note: nt, leaf_index: idx, path, slot: 900 + r, rate_slot: r };
                let pi = prover::spend_inputs(&w, root, domain, 16, audience, 2, request_digest(&r.to_be_bytes()));
                prover::prove(&w, &pi).unwrap();
            });
        }
    });
    let par_ms = t.elapsed().as_secs_f64() * 1e3;

    // Scan cost: one announcement that is not for this seed (the common case), and one that is.
    let keys = stealth::generate_keys(&[7u8; 128]).unwrap();
    let other = stealth::generate_keys(&[9u8; 128]).unwrap();
    let pay_other = stealth::pay(&other.meta_address, &[3u8; 32], &[4u8; 32]).unwrap();
    let pay_mine = stealth::pay(&keys.meta_address, &[5u8; 32], &[6u8; 32]).unwrap();
    let n_scan = 200;
    let t = Instant::now();
    for _ in 0..n_scan {
        assert!(stealth::scan(&keys, &pay_other.stealth_address, &pay_other.announced_key, &[pay_other.view_tag]).is_none());
    }
    let scan_other_us = t.elapsed().as_secs_f64() * 1e6 / n_scan as f64;
    let t = Instant::now();
    for _ in 0..n_scan {
        assert!(stealth::scan(&keys, &pay_mine.stealth_address, &pay_mine.announced_key, &[pay_mine.view_tag]).is_some());
    }
    let scan_mine_us = t.elapsed().as_secs_f64() * 1e6 / n_scan as f64;

    let (pmin, pmed, p95, pmax) = stats(prove_ms);
    let (vmin, vmed, v95, vmax) = stats(verify_ms);
    let (hmin, _, _, hmax) = stats(heap);
    println!("runs {runs}, tree leaves {leaves}, depth {}, single-threaded prover", credit_stark::tree::DEPTH);
    println!("tree build from leaves {build_ms:.1} ms, append one leaf {push_ms:.2} ms, witness path and root {witness_ms:.3} ms");
    println!("prove ms: min {pmin:.1} median {pmed:.1} p95 {p95:.1} max {pmax:.1}");
    println!("verify ms: min {vmin:.2} median {vmed:.2} p95 {v95:.2} max {vmax:.2}");
    let (smin, smed, _, smax) = stats(sizes);
    println!("proof size bytes: min {smin} median {smed} max {smax} (the JSON envelope carries it as hex, twice the characters)");
    println!("peak heap during one proof: {:.1} to {:.1} MiB", hmin / 1048576.0, hmax / 1048576.0);
    println!("process max RSS: {:.1} MiB (before proving {:.1} MiB)", max_rss_bytes() as f64 / 1048576.0, rss0 as f64 / 1048576.0);
    println!("8 proofs on 8 threads: {par_ms:.1} ms wall");
    println!("scan one announcement: {scan_other_us:.0} us (not ours), {scan_mine_us:.0} us (ours)");
}
