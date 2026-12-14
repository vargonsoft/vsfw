//! Time-based one-time passwords (RFC 6238, HMAC-SHA1, 6 digits, 30 seconds),
//! the codes of authenticator apps, for two-factor login to the web interface.

use ring::hmac;

const STEP: u64 = 30;
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32(data: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Base32 without padding; spaces, hyphens and lower case are accepted.
pub fn unbase32(s: &str) -> Option<Vec<u8>> {
    let mut out = vec![];
    let (mut buf, mut bits) = (0u32, 0);
    for c in s.chars().filter(|c| !matches!(c, ' ' | '-' | '=')) {
        let v = B32.iter().position(|&x| x as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// A new secret (160 bits, as RFC 4226 recommends), in base32.
pub fn new_secret() -> String {
    use std::io::Read;
    let mut b = [0u8; 20];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut b)).expect("reading /dev/urandom");
    base32(&b)
}

fn code_at(key: &[u8], counter: u64, digits: u32) -> u32 {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key), &counter.to_be_bytes());
    let h = tag.as_ref();
    let o = (h[h.len() - 1] & 15) as usize;
    let n = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    n % 10u32.pow(digits)
}

/// The time step a code belongs to, if it is right for the time `now` or one
/// step before or after it (clock drift), and later than `last` (no reuse).
pub fn check(secret: &str, code: &str, now: u64, last: u64) -> Option<u64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let key = unbase32(secret)?;
    let t = now / STEP;
    [t.saturating_sub(1), t, t + 1].into_iter().find(|&c| c > last && code_at(&key, c, 6) == want)
}

/// The otpauth URI that authenticator apps read from a QR code.
pub fn uri(secret: &str, user: &str, host: &str) -> String {
    let enc = |s: &str| -> String {
        s.bytes()
            .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
            .collect()
    };
    format!("otpauth://totp/{}:{}?secret={secret}&issuer={}&algorithm=SHA1&digits=6&period=30", enc("vsfw"), enc(&format!("{user}@{host}")), enc("vsfw"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        let key = b"12345678901234567890";
        // RFC 6238 appendix B (SHA1, 8 digits): 94287082, 07081804, 14050471.
        assert_eq!(code_at(key, 59 / 30, 8), 94287082);
        assert_eq!(code_at(key, 1111111109 / 30, 8), 7081804);
        assert_eq!(code_at(key, 1111111111 / 30, 8), 14050471);
        let secret = base32(key);
        assert_eq!(secret, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(unbase32("gezd gnbv-gy3tqojqgezdgnbvgy3tqojq").unwrap(), key);
        assert_eq!(check(&secret, "081804", 1111111109, 0), Some(1111111109 / 30));
        assert_eq!(check(&secret, "081 804", 1111111109 + 30, 0), Some(1111111109 / 30), "one step late is accepted");
        assert_eq!(check(&secret, "081804", 1111111109 + 90, 0), None, "three steps late is not");
        assert_eq!(check(&secret, "081804", 1111111109, 1111111109 / 30), None, "a used code is refused");
        assert_eq!(check(&secret, "08180", 1111111109, 0), None);
        assert_eq!(base32(&[0xff]), "74");
        assert_eq!(uri("ABC", "a b", "fw"), "otpauth://totp/vsfw:a%20b%40fw?secret=ABC&issuer=vsfw&algorithm=SHA1&digits=6&period=30");
    }
}
