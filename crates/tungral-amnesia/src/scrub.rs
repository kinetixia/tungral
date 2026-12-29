// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, ensure};
use zeroize::Zeroize;

/// Fill and clear up to 512 MiB of newly allocated anonymous pages.
/// This leaves pinned pages and memory owned by other processes untouched.
pub fn scrub(kib: usize) -> Result<()> {
    ensure!((1..=524288).contains(&kib), "Invalid scrub size");
    let bytes = kib * 1024;
    let mut pages = Vec::<u8>::new();
    pages.try_reserve_exact(bytes)?;
    pages.resize(bytes, 0xff);
    std::hint::black_box(&pages);
    pages.zeroize();
    eprintln!("Cleared {kib} KiB of allocated memory");
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn bounded_allocation() {
        super::scrub(64).unwrap();
        assert!(super::scrub(usize::MAX).is_err());
    }
}
