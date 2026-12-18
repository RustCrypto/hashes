use core::array;

#[inline(always)]
pub(crate) fn xor<const N: usize>(a: [u64; N], b: [u64; N]) -> [u64; N] {
    array::from_fn(|i| a[i] ^ b[i])
}

#[inline(always)]
pub(crate) fn read_u64_le<const N: usize, const M: usize>(src: &[u8; N]) -> [u64; M] {
    assert_eq!(N, 8 * M);
    let (chunks, tail) = src.as_chunks();
    assert!(tail.is_empty());
    array::from_fn(|i| u64::from_le_bytes(chunks[i]))
}

#[inline(always)]
pub(crate) fn write_u64_le(src: &[u64], dst: &mut [u8]) {
    assert_eq!(8 * src.len(), dst.len());
    let (chunks, tail) = dst.as_chunks_mut();
    assert!(tail.is_empty());
    for (src, dst) in src.iter().zip(chunks) {
        *dst = src.to_le_bytes();
    }
}

#[inline(always)]
pub(crate) fn write_u64_be(src: &[u64], dst: &mut [u8]) {
    assert_eq!(8 * src.len(), dst.len());
    let (chunks, tail) = dst.as_chunks_mut();
    assert!(tail.is_empty());
    for (src, dst) in src.iter().zip(chunks) {
        *dst = src.to_be_bytes();
    }
}

#[inline(always)]
pub(crate) fn read_u64_be<const N: usize, const M: usize>(block: &[u8; N]) -> [u64; M] {
    assert_eq!(N, 8 * M);
    let (chunks, tail) = block.as_chunks();
    assert!(tail.is_empty());
    array::from_fn(|i| u64::from_be_bytes(chunks[i]))
}
