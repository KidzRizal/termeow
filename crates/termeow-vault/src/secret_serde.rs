//! Serialisasi `SecretString` HANYA untuk penyimpanan terenkripsi di vault.
//! Tipe ini sengaja tidak punya `Serialize` umum (tidak boleh ke IPC UI).

use serde::{Deserialize, Deserializer, Serializer};
use termeow_crypto::SecretString;

pub fn serialize<S: Serializer>(v: &Option<SecretString>, s: S) -> Result<S::Ok, S::Error> {
    match v {
        Some(x) => s.serialize_some(x.expose()),
        None => s.serialize_none(),
    }
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<SecretString>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.map(SecretString::from))
}
