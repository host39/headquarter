//! Enrollment tokens, key hashes and fingerprints.

use headquarter_protocol::{Invalid, KeyHash, Secret, Token, TokenId};

fn token() -> Token {
    Token {
        id: TokenId([0xab; 9]),
        secret: Secret([0x5c; 16]),
        pin: KeyHash([0xff; 32]),
    }
}

#[test]
fn a_token_round_trips_through_its_text() {
    let text = token().to_string();
    let parts: Vec<&str> = text.split('.').collect();
    assert_eq!(parts[0], "hq1");
    assert_eq!(parts[1].len(), 12);
    assert_eq!(parts[2].len(), 22);
    assert_eq!(parts[3].len(), 43);
    assert_eq!(text.parse::<Token>(), Ok(token()));
    assert_eq!(format!("{text}\n").parse::<Token>(), Ok(token()));
}

#[test]
fn malformed_tokens_are_rejected() {
    let text = token().to_string();
    let wrong_scheme = text.replacen("hq1", "hq2", 1);
    let short_secret = {
        let mut parts: Vec<String> = text.split('.').map(str::to_owned).collect();
        parts[2].pop();
        parts.join(".")
    };
    let long_pin = format!("{text}A");
    let extra_part = format!("{text}.x");
    let padded = format!("{text}=");
    for bad in [
        "",
        "hq1",
        wrong_scheme.as_str(),
        short_secret.as_str(),
        long_pin.as_str(),
        extra_part.as_str(),
        padded.as_str(),
        "hq1.!!!!!!!!!!!!.AAAAAAAAAAAAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert_eq!(bad.parse::<Token>(), Err(Invalid::Token), "{bad}");
    }
}

#[test]
fn debug_never_prints_the_secret() {
    let token = token();
    let debug = format!("{token:?}");
    assert!(!debug.contains(&token.secret.to_string()), "{debug}");
    assert!(debug.contains("Secret(..)"));
}

#[test]
fn fingerprints_are_100_bits_in_groups_of_four() {
    assert_eq!(KeyHash([0; 32]).fingerprint(), "AAAA-AAAA-AAAA-AAAA-AAAA");
    assert_eq!(
        KeyHash([0xff; 32]).fingerprint(),
        "7777-7777-7777-7777-7777"
    );
    // 0x08 0x86 0x42 = 00001 00010 00011 00100 0010...: B C D E.
    let mut hash = [0; 32];
    hash[..3].copy_from_slice(&[0x08, 0x86, 0x42]);
    assert!(KeyHash(hash).fingerprint().starts_with("BCDE-"));
    // Only the first 100 bits count: byte 12 holds bits 96 to 103.
    let mut late = [0; 32];
    late[12] = 0x0f;
    assert_eq!(KeyHash(late).fingerprint(), "AAAA-AAAA-AAAA-AAAA-AAAA");
    late[12] = 0x10;
    assert_eq!(KeyHash(late).fingerprint(), "AAAA-AAAA-AAAA-AAAA-AAAB");
}
