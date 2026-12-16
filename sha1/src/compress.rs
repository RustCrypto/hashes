cfg_select! {
    sha1_backend = "soft" => {
        mod soft;
        pub(crate) use soft::compress;
    }
    sha1_backend = "aarch64-sha2" => {
        mod aarch64_sha2;

        #[cfg(not(target_feature = "sha2"))]
        compile_error!("aarch64-sha2 backend requires sha2 target feature");

        pub(crate) fn compress(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
            // SAFETY: we checked above that the required target features are enabled
            unsafe { aarch64_sha2::compress(state, blocks) }
        }
    }
    sha1_backend = "x86-sha" => {
        mod x86_sha;

        #[cfg(not(all(
            target_feature = "sha",
            target_feature = "sse2",
            target_feature = "ssse3",
            target_feature = "sse4.1",
        )))]
        compile_error!("x86-sha backend requires sha, sse2, ssse3, sse4.1 target features");

        pub(crate) fn compress(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
            // SAFETY: we checked above that the required target features are enabled
            unsafe { x86_sha::compress(state, blocks) }
        }
    }
    target_arch = "loongarch64" => {
        mod loongarch64_asm;
        pub(crate) use loongarch64_asm::compress;
    }
    _ => {
        mod soft;

        cfg_select! {
            any(target_arch = "x86", target_arch = "x86_64") => {
                mod x86_sha;
                cpufeatures::new!(shani_cpuid, "sha", "sse2", "ssse3", "sse4.1");
            }
            target_arch = "aarch64" => {
                mod aarch64_sha2;
                cpufeatures::new!(sha2_hwcap, "sha2");
            }
            _ => {}
        }

        pub(crate) fn compress(state: &mut [u32; 5], blocks: &[[u8; 64]]) {
            cfg_select! {
                any(target_arch = "x86", target_arch = "x86_64") => {
                    if shani_cpuid::get() {
                        // SAFETY: we checked that required target features are available
                        return unsafe { x86_sha::compress(state, blocks) };
                    }
                }
                target_arch = "aarch64" => {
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
