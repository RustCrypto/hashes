//! `ZeroizeOnDrop` support for the fixed-output hashers.

#[cfg(feature = "zeroize")]
#[test]
fn zeroize_on_drop() {
    use blake2::{Blake2b512, Blake2bMac512, Blake2s256, Blake2sMac256};
    use digest::zeroize::ZeroizeOnDrop;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    assert_zeroize_on_drop::<Blake2b512>();
    assert_zeroize_on_drop::<Blake2s256>();
    assert_zeroize_on_drop::<Blake2bMac512>();
    assert_zeroize_on_drop::<Blake2sMac256>();
}
