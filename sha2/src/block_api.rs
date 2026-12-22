use crate::consts;
use core::fmt;
use digest::{
    HashMarker, Output, Reset,
    array::Array,
    block_api::{
        AlgorithmName, Block, BlockSizeUser, Buffer, BufferKindUser, Eager, FixedOutputCore,
        OutputSizeUser, UpdateCore,
    },
    common::hazmat::{DeserializeStateError, SerializableState, SerializedState},
    typenum::{U28, U32, U40, U48, U64, U80, U128, Unsigned},
};

pub use crate::{sha256::compress256, sha512::compress512};

macro_rules! impl_sha2_core {
    (Sha256, $($variant:tt)*) => {
        impl_sha2_core!(
            (Sha256, u32, u64, U64, U32, U40, compress256, len64_padding_be),
            $($variant)*
        );
    };
    (Sha512, $($variant:tt)*) => {
        impl_sha2_core!(
            (Sha512, u64, u128, U128, U64, U80, compress512, len128_padding_be),
            $($variant)*
        );
    };
    (
        ($family:ident, $word:ty, $len:ty, $block:ty, $state_size:ty,
         $serialized_size:ty, $compress:ident, $pad:ident),
        $name:ident, $iv:ident, $out:ty, $alg:literal
    ) => {
        #[doc = concat!("Block-level core for ", $alg, ".")]
        #[derive(Clone)]
        pub struct $name {
            state: [$word; 8],
            block_len: $len,
        }

        impl HashMarker for $name {}

        impl BlockSizeUser for $name {
            type BlockSize = $block;
        }

        impl BufferKindUser for $name {
            type BufferKind = Eager;
        }

        impl OutputSizeUser for $name {
            type OutputSize = $out;
        }

        impl Default for $name {
            #[inline]
            fn default() -> Self {
                Self {
                    state: consts::$iv,
                    block_len: 0,
                }
            }
        }

        impl Reset for $name {
            #[inline]
            fn reset(&mut self) {
                *self = Self::default();
            }
        }

        impl UpdateCore for $name {
            #[inline]
            fn update_blocks(&mut self, blocks: &[Block<Self>]) {
                self.block_len += blocks.len() as $len;
                $compress(&mut self.state, Array::cast_slice_to_core(blocks));
            }
        }

        impl FixedOutputCore for $name {
            #[inline]
            fn finalize_fixed_core(&mut self, buffer: &mut Buffer<Self>, out: &mut Output<Self>) {
                let bs = Self::BlockSize::USIZE as $len;
                let bit_len = 8 * (buffer.get_pos() as $len + bs * self.block_len);
                buffer.$pad(bit_len, |b| $compress(&mut self.state, &[b.0]));

                // SHA-512/224 uses only the first four bytes of its last word.
                for (chunk, word) in out.chunks_mut(size_of::<$word>()).zip(&self.state) {
                    chunk.copy_from_slice(&word.to_be_bytes()[..chunk.len()]);
                }
            }
        }

        impl AlgorithmName for $name {
            fn write_alg_name(f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}_{}", stringify!($family), <$out>::USIZE)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " { ... }"))
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                #[cfg(feature = "zeroize")]
                {
                    use digest::zeroize::Zeroize;
                    self.state.zeroize();
                    self.block_len.zeroize();
                }
            }
        }

        #[cfg(feature = "zeroize")]
        impl digest::zeroize::ZeroizeOnDrop for $name {}

        impl SerializableState for $name {
            type SerializedStateSize = $serialized_size;

            fn serialize(&self) -> SerializedState<Self> {
                let mut res = SerializedState::<Self>::default();
                let (state, len) = res.split_at_mut(<$state_size>::USIZE);
                let (chunks, tail) = state.as_chunks_mut();
                assert!(tail.is_empty());
                for (chunk, word) in chunks.iter_mut().zip(&self.state) {
                    *chunk = word.to_le_bytes();
                }
                len.copy_from_slice(&self.block_len.to_le_bytes());
                res
            }

            fn deserialize(
                serialized_state: &SerializedState<Self>,
            ) -> Result<Self, DeserializeStateError> {
                let (state, len) = serialized_state.split::<$state_size>();
                let (chunks, tail) = state.as_chunks();
                assert!(tail.is_empty());
                let state = core::array::from_fn(|i| <$word>::from_le_bytes(chunks[i]));
                let block_len = <$len>::from_le_bytes(*len.as_ref());
                Ok(Self { state, block_len })
            }
        }
    };
}

impl_sha2_core!(Sha256, Sha224Core, H256_224, U28, "SHA-224");
impl_sha2_core!(Sha256, Sha256Core, H256_256, U32, "SHA-256");
impl_sha2_core!(Sha512, Sha384Core, H512_384, U48, "SHA-384");
impl_sha2_core!(Sha512, Sha512Core, H512_512, U64, "SHA-512");
impl_sha2_core!(Sha512, Sha512_224Core, H512_224, U28, "SHA-512/224");
impl_sha2_core!(Sha512, Sha512_256Core, H512_256, U32, "SHA-512/256");
