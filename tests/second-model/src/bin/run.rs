//! run <so> <seeds> <steps> [first seed]          program against model
//! run <so> bugs <max seeds> <steps>              every planted mistake must be found
use guard_spec::{model::BUGS, sim::*};
use std::collections::BTreeMap;
use std::sync::{atomic::{AtomicU64, Ordering::SeqCst}, Mutex};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let so = std::fs::read(&a[1]).unwrap();
    let threads = std::env::var("THREADS").ok().and_then(|x| x.parse().ok()).unwrap_or(3);
    let t = std::time::Instant::now();
    if a[2] == "bugs" {
        let (max, steps): (u64, usize) = (a[3].parse().unwrap(), a[4].parse().unwrap());
        let next = AtomicU64::new(0);
        let lines = Mutex::new(BTreeMap::new());
        std::thread::scope(|sc| for _ in 0..threads { sc.spawn(|| loop {
            let Some((bug, name)) = BUGS.get(next.fetch_add(1, SeqCst) as usize) else { break };
            let mut line = format!("NOT FOUND in {max} runs");
            for seed in 0..max {
                let s = generate(seed, steps, seed % 3 == 2);
                if play(&so, *bug, &s, false).0.is_err() { let (r, m) = reduce(&so, *bug, s); line = format!("run {seed:>3}, reduced to {:>2} steps: {}", r.len(), m.lines().next().unwrap().chars().take(90).collect::<String>()); break }
            }
            lines.lock().unwrap().insert(*bug, format!("{bug:>2} {name:<74} {line}"));
        }); });
        let l = lines.into_inner().unwrap();
        for x in l.values() { println!("{x}") }
        println!("{} of {} planted mistakes found, {:?}", l.values().filter(|x| !x.contains("NOT FOUND")).count(), BUGS.len(), t.elapsed());
        return;
    }
    let (seeds, steps): (u64, usize) = (a[2].parse().unwrap(), a[3].parse().unwrap());
    let first: u64 = a.get(4).map(|x| x.parse().unwrap()).unwrap_or(0);
    let next = AtomicU64::new(first);
    let stat = Mutex::new(BTreeMap::<String, u64>::new());
    let diffs = Mutex::new(BTreeMap::<String, (u64, String)>::new());
    let (cu, by) = (Mutex::new(BTreeMap::<u8, u64>::new()), Mutex::new(BTreeMap::<u8, usize>::new()));
    std::thread::scope(|sc| for _ in 0..threads { sc.spawn(|| loop {
        let seed = next.fetch_add(1, SeqCst);
        if seed >= first + seeds { break }
        let s = generate(seed, steps, seed % 3 == 2);
        let (o, sim) = play(&so, 0, &s, false);
        for (k, v) in sim.stat { *stat.lock().unwrap().entry(k).or_default() += v }
        for (k, v) in &sim.w.max_cu { let mut c = cu.lock().unwrap(); let e = c.entry(*k).or_default(); *e = (*e).max(*v) }
        for (k, v) in &sim.w.max_size { let mut c = by.lock().unwrap(); let e = c.entry(*k).or_default(); *e = (*e).max(*v) }
        if let Err((_, e)) = o {
            let key: String = e.lines().next().unwrap().chars().take(70).collect();
            let mut d = diffs.lock().unwrap();
            if let Some(x) = d.get_mut(&key) { x.0 += 1; continue }
            d.insert(key.clone(), (1, String::new()));
            drop(d);
            let (r, m) = reduce(&so, 0, s);
            let text = format!("seed {seed}, {} steps\n{}  {m}\n", r.len(), r.iter().map(|x| format!("  {x:?}\n")).collect::<String>());
            diffs.lock().unwrap().get_mut(&key).unwrap().1 = text;
        }
    }); });
    let st = stat.into_inner().unwrap();
    for (k, v) in &st { println!("{k:<24}{v}") }
    println!("transactions {}   compute {:?}   bytes {:?}", st.values().sum::<u64>(), cu.into_inner().unwrap(), by.into_inner().unwrap());
    let d = diffs.into_inner().unwrap();
    for (k, (n, t)) in &d { println!("\nDIFFERENCE in {n} runs: {k}\n{t}") }
    println!("{seeds} runs, {} kinds of difference, {:?}", d.len(), t.elapsed());
    if !d.is_empty() { std::process::exit(1) }
}
