use super::*;
use anyhow::Context;

// Load public certificate from file.
#[cfg(feature = "tls")]
pub fn load_certs<T: AsRef<Path>>(file_name: T) -> Result<Vec<CertificateDer<'static>>> {
    let mut certs = vec![];
    for cert in CertificateDer::pem_file_iter(file_name.as_ref()).with_context(|| {
        format!(
            "Failed to load cert file at `{}`",
            file_name.as_ref().display()
        )
    })? {
        let cert = cert.with_context(|| {
            format!(
                "Invalid certificate data in file `{}`",
                file_name.as_ref().display()
            )
        })?;
        certs.push(cert)
    }
    if certs.is_empty() {
        anyhow::bail!(
            "No supported certificate in file `{}`",
            file_name.as_ref().display()
        );
    }
    Ok(certs)
}

// Load private key from file.
#[cfg(feature = "tls")]
pub fn load_private_key<T: AsRef<Path>>(file_name: T) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(file_name.as_ref()).with_context(|| {
        format!(
            "Failed to load key file at `{}`",
            file_name.as_ref().display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_fs::prelude::*;

    #[test]
    fn load_certs_rejects_empty_and_corrupt_pem() {
        let dir = assert_fs::TempDir::new().unwrap();
        let empty = dir.child("empty.pem");
        empty.write_str("").unwrap();
        let err = load_certs(empty.path()).unwrap_err().to_string();
        assert!(err.contains("No supported certificate"), "{err}");

        let corrupt = dir.child("corrupt.pem");
        corrupt
            .write_str("-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n")
            .unwrap();
        let err = load_certs(corrupt.path()).unwrap_err().to_string();
        assert!(err.contains("Invalid certificate data"), "{err}");
    }

    #[test]
    fn load_private_key_rejects_corrupt_pem() {
        let dir = assert_fs::TempDir::new().unwrap();
        let key = dir.child("key.pem");
        key.write_str("not a private key").unwrap();
        let err = load_private_key(key.path()).unwrap_err().to_string();
        assert!(err.contains("Failed to load key file at"), "{err}");
    }
}
