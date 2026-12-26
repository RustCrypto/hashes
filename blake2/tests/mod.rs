use digest::consts::{U17, U44};
#[cfg(feature = "reset")]
use digest::dev::fixed_reset_test as fixed_test;
#[cfg(not(feature = "reset"))]
use digest::dev::fixed_test;
use digest::new_test;

new_test!(blake2b_kat, blake2::Blake2b512, fixed_test);
new_test!(blake2b_variable_kat, blake2::Blake2b<U44>, fixed_test);
new_test!(blake2s_variable_kat, blake2::Blake2s<U17>, fixed_test);
