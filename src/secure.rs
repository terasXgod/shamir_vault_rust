use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

static MEMORY_LOCK_WARNING_SHOWN: AtomicBool = AtomicBool::new(false);

fn warn_if_unlocked(locked: bool) {
    if !locked && !MEMORY_LOCK_WARNING_SHOWN.swap(true, Ordering::Relaxed) {
        eprintln!(
            "Предупреждение: ОС не заблокировала чувствительную память; защита от swap не гарантируется."
        );
    }
}

pub struct SecretBytes {
    bytes: Zeroizing<Vec<u8>>,
    locked: bool,
}

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self::from_zeroizing(Zeroizing::new(bytes))
    }

    pub fn from_zeroizing(mut bytes: Zeroizing<Vec<u8>>) -> Self {
        let locked = if bytes.is_empty() {
            false
        } else {
            // The allocation is not resized while locked and remains stable when Vec moves.
            unsafe { memsec::mlock(bytes.as_mut_ptr(), bytes.len()) }
        };
        if !bytes.is_empty() {
            warn_if_unlocked(locked);
        }
        Self { bytes, locked }
    }
}

impl Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        if self.locked {
            // munlock also wipes the locked region before releasing it.
            unsafe {
                memsec::munlock(self.bytes.as_mut_ptr(), self.bytes.len());
            }
        }
    }
}

pub struct SecretString {
    value: Zeroizing<String>,
    locked: bool,
}

impl SecretString {
    pub fn new(value: String) -> Self {
        let mut value = Zeroizing::new(value);
        let bytes = value.as_mut_ptr();
        let len = value.len();
        let locked = if len == 0 {
            false
        } else {
            // SecretString is immutable, so its allocation remains stable while locked.
            unsafe { memsec::mlock(bytes, len) }
        };
        if len > 0 {
            warn_if_unlocked(locked);
        }
        Self { value, locked }
    }

    pub fn expose(&self) -> &str {
        &self.value
    }
}

impl Deref for SecretString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.expose()
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::new)
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        if self.locked {
            let bytes = self.value.as_mut_ptr();
            let len = self.value.len();
            // munlock also wipes the locked region before releasing it.
            unsafe {
                memsec::munlock(bytes, len);
            }
        }
    }
}
