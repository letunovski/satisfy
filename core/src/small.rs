//! inline-or-heap byte string, 24 bytes: <=23 stored in place.
//! short keys never hit the allocator.

use std::borrow::Borrow;
use std::hash::{Hash, Hasher};

const CAP: usize = 23;
const HEAP: u8 = 255;

/// Layout: last byte is the tag. tag <= 23 → inline, len = tag, bytes
/// in [0..len]. tag == HEAP → bytes[0..8] = ptr (u64 LE), bytes[8..16]
/// = len (u64 LE).
#[repr(transparent)]
pub struct SmallBytes([u8; 24]);

impl SmallBytes {
    #[inline]
    pub fn new(s: &[u8]) -> Self {
        let mut b = [0u8; 24];
        if s.len() <= CAP {
            b[..s.len()].copy_from_slice(s);
            b[23] = s.len() as u8;
        } else {
            let bx: Box<[u8]> = s.into();
            let raw = Box::into_raw(bx);
            b[..8].copy_from_slice(&(raw as *mut u8 as u64).to_le_bytes());
            b[8..16].copy_from_slice(&(raw.len() as u64).to_le_bytes());
            b[23] = HEAP;
        }
        Self(b)
    }

    pub fn from_box(bx: Box<[u8]>) -> Self {
        if bx.len() <= CAP {
            return Self::new(&bx);
        }
        let mut b = [0u8; 24];
        let raw = Box::into_raw(bx);
        b[..8].copy_from_slice(&(raw as *mut u8 as u64).to_le_bytes());
        b[8..16].copy_from_slice(&(raw.len() as u64).to_le_bytes());
        b[23] = HEAP;
        Self(b)
    }

    #[inline]
    fn heap_parts(&self) -> (*mut u8, usize) {
        let ptr = u64::from_le_bytes(self.0[..8].try_into().unwrap()) as *mut u8;
        let len = u64::from_le_bytes(self.0[8..16].try_into().unwrap()) as usize;
        (ptr, len)
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        let tag = self.0[23];
        if tag != HEAP {
            &self.0[..tag as usize]
        } else {
            let (ptr, len) = self.heap_parts();
            unsafe { std::slice::from_raw_parts(ptr, len) }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        let tag = self.0[23];
        if tag != HEAP {
            tag as usize
        } else {
            self.heap_parts().1
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Clone for SmallBytes {
    fn clone(&self) -> Self {
        Self::new(self.as_slice())
    }
}

impl Drop for SmallBytes {
    fn drop(&mut self) {
        if self.0[23] == HEAP {
            let (ptr, len) = self.heap_parts();
            drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)) });
        }
    }
}

impl std::ops::Deref for SmallBytes {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for SmallBytes {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Borrow<[u8]> for SmallBytes {
    #[inline]
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for SmallBytes {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
        self.as_slice() == o.as_slice()
    }
}
impl Eq for SmallBytes {}

impl Hash for SmallBytes {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.as_slice().hash(h)
    }
}

impl PartialEq<[u8]> for SmallBytes {
    fn eq(&self, o: &[u8]) -> bool {
        self.as_slice() == o
    }
}
impl PartialEq<SmallBytes> for [u8] {
    fn eq(&self, o: &SmallBytes) -> bool {
        self == o.as_slice()
    }
}

impl From<&[u8]> for SmallBytes {
    #[inline]
    fn from(s: &[u8]) -> Self {
        Self::new(s)
    }
}
impl From<Box<[u8]>> for SmallBytes {
    #[inline]
    fn from(b: Box<[u8]>) -> Self {
        Self::from_box(b)
    }
}
impl From<Vec<u8>> for SmallBytes {
    #[inline]
    fn from(v: Vec<u8>) -> Self {
        Self::from_box(v.into_boxed_slice())
    }
}
impl<const N: usize> From<&[u8; N]> for SmallBytes {
    #[inline]
    fn from(s: &[u8; N]) -> Self {
        Self::new(s)
    }
}

// The heap pointee is owned; sharing/moving the value moves ownership.
unsafe impl Send for SmallBytes {}
unsafe impl Sync for SmallBytes {}

impl std::fmt::Debug for SmallBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_roundtrip() {
        let s = SmallBytes::new(b"key:000000000123");
        assert_eq!(s.as_slice(), b"key:000000000123");
        assert_eq!(s.len(), 16);
        let c = s.clone();
        assert_eq!(c.as_slice(), s.as_slice());
        drop(s);
        assert_eq!(c.as_slice(), b"key:000000000123");
    }

    #[test]
    fn boundary_23_24() {
        let a23 = vec![b'x'; 23];
        let a24 = vec![b'y'; 24];
        let s23 = SmallBytes::new(&a23);
        let s24 = SmallBytes::new(&a24);
        assert_eq!(s23.as_slice(), &a23[..]);
        assert_eq!(s24.as_slice(), &a24[..]);
        let c = s24.clone();
        drop(s24);
        assert_eq!(c.as_slice(), &a24[..]);
    }

    #[test]
    fn heap_no_alias() {
        let big: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let s = SmallBytes::new(&big);
        let c = s.clone();
        drop(s);
        assert_eq!(c.as_slice(), &big[..]);
    }

    #[test]
    fn hash_matches_slice() {
        use std::collections::hash_map::DefaultHasher;
        let h = |v: &SmallBytes| {
            let mut d = DefaultHasher::new();
            v.hash(&mut d);
            d.finish()
        };
        let hs = |v: &[u8]| {
            let mut d = DefaultHasher::new();
            v.hash(&mut d);
            d.finish()
        };
        let a = SmallBytes::new(b"same-bytes");
        assert_eq!(h(&a), hs(b"same-bytes"));
    }
}
