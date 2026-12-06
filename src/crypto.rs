use aes_gcm::{Aes256Gcm, Key, Nonce};
use aes_gcm::aead::{Aead, KeyInit};
use base64::Engine;
use rand::Rng;

/// Encryption key (32 bytes).
///
/// NEVER lives in the code. Load order:
/// 1. Environment variable ATLANTIS_MEMORY_KEY (base64 of 32 bytes).
/// 2. Local file data/.memory_key (kept out of git).
/// 3. If neither exists: a random key is generated and saved
///    to data/.memory_key with 0600 permissions.
static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();

fn key() -> &'static [u8; 32] {
    KEY.get_or_init(|| {
        if let Ok(raw) = std::env::var("ATLANTIS_MEMORY_KEY") {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(raw.trim())
                .expect("ATLANTIS_MEMORY_KEY is not valid base64");
            assert!(bytes.len() == 32, "ATLANTIS_MEMORY_KEY must decode to 32 bytes");
            let mut k = [0u8; 32];
            k.copy_from_slice(&bytes);
            return k;
        }
        let path = std::path::Path::new("data/.memory_key");
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(raw.trim()) {
                if bytes.len() == 32 {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&bytes);
                    return k;
                }
            }
        }
        let mut k = [0u8; 32];
        rand::thread_rng().fill(&mut k);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(k);
        if std::fs::write(path, encoded).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
        }
        k
    })
}

/// Cifra un texto plano usando AES-256-GCM
pub fn encrypt(plaintext: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = Key::<Aes256Gcm>::from_slice(key());
    let cipher = Aes256Gcm::new(key);
    
    // Generar nonce aleatorio de 12 bytes
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    
    // Cifrar
    let ciphertext = cipher.encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| format!("Encryption failed: {}", e))?;
    
    // Construir: nonce + ciphertext
    let mut encrypted = nonce_bytes.to_vec();
    encrypted.extend(ciphertext);
    
    // Codificar en base64
    Ok(base64::engine::general_purpose::STANDARD.encode(&encrypted))
}

/// Descifra un texto cifrado (formato: base64(nonce + ciphertext))
pub fn decrypt(encrypted: &str) -> Result<String, Box<dyn std::error::Error>> {
    let key = Key::<Aes256Gcm>::from_slice(key());
    let cipher = Aes256Gcm::new(key);
    
    // Decodificar base64
    let data = base64::engine::general_purpose::STANDARD.decode(encrypted)?;
    
    if data.len() < 28 {
        return Err("Datos muy cortos para ser válidos".into());
    }
    
    // Extraer nonce (12 bytes)
    let nonce = Nonce::from_slice(&data[..12]);
    
    // El resto es ciphertext + tag (16 bytes de tag al final)
    let ciphertext_with_tag = &data[12..];
    
    // Descifrar
    let plaintext = cipher.decrypt(nonce, ciphertext_with_tag)
        .map_err(|e| format!("Decryption failed: {}", e))?;
    
    Ok(String::from_utf8(plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_encrypt_decrypt() {
        let original = "Hola mundo, este es un texto de prueba";
        let encrypted = encrypt(original).unwrap();
        let decrypted = decrypt(&encrypted).unwrap();
        assert_eq!(original, decrypted);
    }
    
    #[test]
    fn test_decrypt_plain_json() {
        let plain_json = r#"{"test":"value"}"#;
        let result = decrypt(plain_json);
        assert!(result.is_err());
    }
}
