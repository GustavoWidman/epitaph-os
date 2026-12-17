//! One departure and one arrival per iteration, keeping two packets
//! outstanding per flow. Advance the simulated clock only when blocked.
use queue::{Fair, Kind, Pacing, Packet, Queue};
use std::{hint::black_box, time::Instant};

struct Frame(u32);

impl Packet for Frame {
    fn bytes(&self) -> u32 {
        1500
    }
    fn flow(&self) -> u32 {
        self.0
    }
}

fn measure(kind: Kind, flows: u32) -> u128 {
    let mut q = Queue::new(kind, flows * 2);
    for i in 0..flows {
        q.enqueue(Frame(i), 0);
        q.enqueue(Frame(i), 0);
    }
    let mut now = 0;
    let mut run = |iterations| {
        let start = Instant::now();
        for _ in 0..iterations {
            let frame = q.dequeue(now).unwrap_or_else(|| {
                now = q.deadline().expect("next paced flow");
                q.dequeue(now).unwrap()
            });
            q.enqueue(black_box(frame), now);
        }
        start.elapsed().as_nanos() / u128::from(iterations)
    };
    run(flows);
    let mut samples = [0; 5];
    for sample in &mut samples {
        *sample = run(100_000);
    }
    assert_eq!(q.stats.drops, 0);
    samples.sort_unstable();
    samples[2]
}

fn main() {
    println!("flows        fq    fq paced   fq_codel    ns/dequeue + enqueue");
    for flows in [1, 100, 10_000, 100_000] {
        let fq = |enabled| {
            Kind::Fq(Pacing {
                enabled,
                max_rate: 1_500_000,
                quantum: 1500,
                initial: 1500,
                ..Default::default()
            })
        };
        let fair = Kind::FqCodel(Fair {
            flows,
            quantum: 1500,
            memory: u32::MAX,
            ..Default::default()
        });
        println!(
            "{flows:6} {:8} {:11} {:10}",
            measure(fq(false), flows),
            measure(fq(true), flows),
            measure(fair, flows)
        );
    }
}
