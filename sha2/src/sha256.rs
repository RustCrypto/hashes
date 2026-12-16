cfg_select! {
    sha2_backend = "soft" => {
        mod soft;
        use soft::compress;
    }
    sha2_backend = "riscv-zknh" => {
        mod riscv_zknh;

        #[cfg(not(target_feature = "zknh"))]
        compile_error!("riscv-zknh backend requires `zknh` target feature");

        fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
            // SAFETY: we checked above that the required target features are enabled
            unsafe { riscv_zknh::compress(state, blocks) }
        }
    }
    sha2_256_backend = "soft" => {
        mod soft;
        use soft::compress;
    }
    sha2_256_backend = "riscv-zknh" => {
        mod riscv_zknh;

        #[cfg(not(target_feature = "zknh"))]
        compile_error!("riscv-zknh backend requires `zknh` target feature");

        fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
            // SAFETY: we checked above that the required target features are enabled
            unsafe { riscv_zknh::compress(state, blocks) }
        }
    }
    sha2_256_backend = "x86-sha" => {
        mod x86_sha;

        #[cfg(not(all(target_feature = "sha", target_feature = "sse4.1")))]
        compile_error!("x86-sha backend requires `sha` and `sse4.1` target features");

        fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
            // SAFETY: we checked above that the required target features are enabled
            unsafe { x86_sha::compress(state, blocks) }
        }
    }
    sha2_256_backend = "aarch64-sha2" => {
        mod aarch64_sha2;

        #[cfg(not(target_feature = "sha2"))]
        compile_error!("aarch64-sha2 backend requires `sha2` target feature");

        fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
            // SAFETY: we checked above that the required target features are enabled
            unsafe { aarch64_sha2::compress(state, blocks) }
        }
    }
    target_arch = "loongarch64" => {
        mod loongarch64_asm;
        use loongarch64_asm::compress;
    }
    all(target_arch = "wasm32", target_feature = "simd128") => {
        mod wasm32_simd128;
        use wasm32_simd128::compress;
    }
    _ => {
        mod soft;

        cfg_select! {
            any(target_arch = "x86", target_arch = "x86_64") => {
                mod x86_sha;
                cpufeatures::new!(shani_cpuid, "sha", "sse4.1");
            }
            all(target_arch = "aarch64", not(miri)) => {
                // note: Miri does not support the sha2 intrinsics, but on macOS targets
                // the target feature gets enabled at compile time
                mod aarch64_sha2;
                cpufeatures::new!(sha2_hwcap, "sha2");
            }
            _ => {}
        }

        fn compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
            cfg_select! {
                any(target_arch = "x86", target_arch = "x86_64") => {
                    if shani_cpuid::get() {
                        // SAFETY: we checked that required target features are available
                        return unsafe { x86_sha::compress(state, blocks) };
                    }
                }
                all(target_arch = "aarch64", not(miri)) => {
                    if sha2_hwcap::get() {
                        // SAFETY: we checked that `sha2` target feature is available
                        return unsafe { aarch64_sha2::compress(state, blocks) };
                    }
                }
                _ => {}
            }

            soft::compress(state, blocks);
        }
    }
}

/// Raw SHA-256 compression function.
///
/// This is a low-level "hazmat" API which provides direct access to the core
/// functionality of SHA-256.
pub fn compress256(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    compress(state, blocks)
}
