// SPDX-License-Identifier: MPL-2.0
use anyhow::{Result, ensure};
use zeroize::Zeroize;

// Anonymous pages only. This cannot reach pinned memory or other processes.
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
