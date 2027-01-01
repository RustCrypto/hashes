use digest::Digest;
use sha1_checked::Sha1;

pub fn collision_test(
    input_path: &str,
    hash: [u8; 20],
    mitigated_hash: [u8; 20],
    reduced_rounds_mitigated: Option<[u8; 20]>,
    reduced_rounds: bool,
    allow_skip: bool,
) {
    let p = std::env::current_dir()
        .unwrap()
        .join("tests")
        .join(input_path);

    if !p.exists() && allow_skip {
        eprintln!("SKIPPING TEST, data not available");
        return;
    }

    let input = std::fs::read(p).unwrap();
    let has_collision = true;

    // No detection.
    let mut ctx = Sha1::builder().detect_collision(false).build();
    ctx.update(&input);
    let d = ctx.try_finalize();
    assert!(!d.has_collision());
    assert_eq!(&d.hash()[..], hash,);

    // No mitigation.
    let mut ctx = Sha1::builder()
        .safe_hash(false)
        .reduced_round_collision(reduced_rounds)
        .build();
    ctx.update(&input);

    let d = ctx.try_finalize();
    assert_eq!(d.has_collision(), has_collision);
    assert_eq!(&d.hash()[..], hash);

    // No mitigation, no optimization.
    let mut ctx = Sha1::builder()
        .safe_hash(false)
        .use_ubc(false)
        .reduced_round_collision(reduced_rounds)
        .build();
    ctx.update(&input);
    let d = ctx.try_finalize();
    assert_eq!(d.has_collision(), has_collision);
    assert_eq!(&d.hash()[..], hash);

    // With mitigation.
    let mut ctx = Sha1::builder()
        .reduced_round_collision(reduced_rounds)
        .build();
    ctx.update(&input);
    let d = ctx.try_finalize();
    assert_eq!(d.has_collision(), has_collision);
    assert_eq!(&d.hash()[..], mitigated_hash);

    if let Some(rr) = reduced_rounds_mitigated {
        let mut ctx = Sha1::builder().reduced_round_collision(true).build();
        ctx.update(&input);
        let d = ctx.try_finalize();
        assert_eq!(d.has_collision(), has_collision);
        assert_eq!(&d.hash()[..], rr);
    }
}
