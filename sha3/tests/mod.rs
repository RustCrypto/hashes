use digest::dev::{feed_rand_16mib, fixed_reset_test};
use digest::{Digest, new_test};
use hex_literal::hex;

new_test!(sha3_224_kat, sha3::Sha3_224, fixed_reset_test);
new_test!(sha3_256_kat, sha3::Sha3_256, fixed_reset_test);
new_test!(sha3_384_kat, sha3::Sha3_384, fixed_reset_test);
new_test!(sha3_512_kat, sha3::Sha3_512, fixed_reset_test);

// Test vectors from https://github.com/kazcw/yellowsun/blob/test-keccak/src/lib.rs#L171
new_test!(keccak_224_kat, sha3::Keccak224, fixed_reset_test);
new_test!(keccak_256_kat, sha3::Keccak256, fixed_reset_test);
new_test!(keccak_384_kat, sha3::Keccak384, fixed_reset_test);
new_test!(keccak_512_kat, sha3::Keccak512, fixed_reset_test);

new_test!(keccak_256_full_kat, sha3::Keccak256Full, fixed_reset_test);

#[test]
fn sha3_224_rand() {
    let mut h = sha3::Sha3_224::new();
    feed_rand_16mib(&mut h);
    assert_eq!(
        h.finalize(),
        hex!("df2a0f2b73fadb9b3e33d58a3b3df6c849dad8648f5fe4f85d2e7ae5")
    );
}

#[test]
fn sha3_256_rand() {
    let mut h = sha3::Sha3_256::new();
    feed_rand_16mib(&mut h);
    assert_eq!(
        h.finalize(),
        hex!("3915b4420ee42fec112ca8d07d8a40b85a12cfa34332d98af502307ed8d29f28")
    );
}

#[test]
fn sha3_384_rand() {
    let mut h = sha3::Sha3_384::new();
    feed_rand_16mib(&mut h);
    assert_eq!(
        h.finalize(),
        hex!(
            "371f15358d03b025c2276da9f57e54ab1670559655dc323de4f2e7039cf77c70"
            "e5533f66e27058b814cf7e687ffde71d"
        )
    );
}

#[test]
fn sha3_512_rand() {
    let mut h = sha3::Sha3_512::new();
    feed_rand_16mib(&mut h);
    assert_eq!(
        h.finalize(),
        hex!(
            "e6b895a5045a4993b98ca8a4da387de7e9254acfa72a5fbccc7498c733796a32"
            "1d424a2f618c8ff55bb4bb1f6b00303c292e1317e0c3b2b35d350bc73817f528"
        )
    );
}

#[test]
fn keccak224_rand() {
    let mut h = sha3::Keccak224::new();
    feed_rand_16mib(&mut h);
    assert_eq!(
        h.finalize(),
        hex!("b7d9f75a38f693349a9c3997546f37202859fe8fde9d1c60e517b113")
    );
}

#[test]
fn keccak256_rand() {
    let mut h = sha3::Keccak256::new();
    feed_rand_16mib(&mut h);
    assert_eq!(
        h.finalize(),
        hex!("ff1e3e8cbc257ed1e3247396e0fc8c2b88aee09005e32c1127218a78300c3ec9")
    );
}

#[test]
fn keccak384_rand() {
    let mut h = sha3::Keccak384::new();
    feed_rand_16mib(&mut h);
    assert_eq!(
        h.finalize(),
        hex!(
            "ba903a03245f273793094b9f2068a407d82fbc3036ef5a3a2328e2577ef39ab0"
            "83353e3a0e0a3753f1d4e61342bcc5fa"
        )
    );
}

#[test]
fn keccak512_rand() {
    let mut h = sha3::Keccak512::new();
    feed_rand_16mib(&mut h);
    assert_eq!(
        h.finalize(),
        hex!(
            "ba70f2bdd03db2d1a9cc37348ab803c9248995d85739e7c744475afd6ad2841d"
            "2d8bf76f99f2f3f6e5ed0ecbc7000e2b2638132335023eae7fc45c38914265d8"
        )
    );
}
