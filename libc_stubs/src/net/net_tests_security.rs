//! TLS 1.3 ECDSA P-256 / WebPKI tests, origin-scoped cookie security tests,
//! no-HTTPS-downgrade & `hr_http_request` tests, and bounds-checked DNS tests.

use crate::net::*;

const TEST_AMAZON_ROOT_CA_3_CERT_DER: [u8; 442] = [
    0x30, 0x82, 0x01, 0xb6, 0x30, 0x82, 0x01, 0x5b, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x13, 0x06,
    0x6c, 0x9f, 0xd5, 0x74, 0x97, 0x36, 0x66, 0x3f, 0x3b, 0x0b, 0x9a, 0xd9, 0xe8, 0x9e, 0x76, 0x03,
    0xf2, 0x4a, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x39,
    0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x0f, 0x30,
    0x0d, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x13, 0x06, 0x41, 0x6d, 0x61, 0x7a, 0x6f, 0x6e, 0x31, 0x19,
    0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x10, 0x41, 0x6d, 0x61, 0x7a, 0x6f, 0x6e, 0x20,
    0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x20, 0x33, 0x30, 0x1e, 0x17, 0x0d, 0x31, 0x35, 0x30,
    0x35, 0x32, 0x36, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x34, 0x30, 0x30, 0x35,
    0x32, 0x36, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x39, 0x31, 0x0b, 0x30, 0x09, 0x06,
    0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x0f, 0x30, 0x0d, 0x06, 0x03, 0x55, 0x04,
    0x0a, 0x13, 0x06, 0x41, 0x6d, 0x61, 0x7a, 0x6f, 0x6e, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x13, 0x10, 0x41, 0x6d, 0x61, 0x7a, 0x6f, 0x6e, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20,
    0x43, 0x41, 0x20, 0x33, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x29,
    0x97, 0xa7, 0xc6, 0x41, 0x7f, 0xc0, 0x0d, 0x9b, 0xe8, 0x01, 0x1b, 0x56, 0xc6, 0xf2, 0x52, 0xa5,
    0xba, 0x2d, 0xb2, 0x12, 0xe8, 0xd2, 0x2e, 0xd7, 0xfa, 0xc9, 0xc5, 0xd8, 0xaa, 0x6d, 0x1f, 0x73,
    0x81, 0x3b, 0x3b, 0x98, 0x6b, 0x39, 0x7c, 0x33, 0xa5, 0xc5, 0x4e, 0x86, 0x8e, 0x80, 0x17, 0x68,
    0x62, 0x45, 0x57, 0x7d, 0x44, 0x58, 0x1d, 0xb3, 0x37, 0xe5, 0x67, 0x08, 0xeb, 0x66, 0xde, 0xa3,
    0x42, 0x30, 0x40, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30,
    0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04,
    0x03, 0x02, 0x01, 0x86, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xab,
    0xb6, 0xdb, 0xd7, 0x06, 0x9e, 0x37, 0xac, 0x30, 0x86, 0x07, 0x91, 0x70, 0xc7, 0x9c, 0xc4, 0x19,
    0xb1, 0x78, 0xc0, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03,
    0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0xe0, 0x85, 0x92, 0xa3, 0x17, 0xb7, 0x8d, 0xf9, 0x2b,
    0x06, 0xa5, 0x93, 0xac, 0x1a, 0x98, 0x68, 0x61, 0x72, 0xfa, 0xe1, 0xa1, 0xd0, 0xfb, 0x1c, 0x78,
    0x60, 0xa6, 0x43, 0x99, 0xc5, 0xb8, 0xc4, 0x02, 0x21, 0x00, 0x9c, 0x02, 0xef, 0xf1, 0x94, 0x9c,
    0xb3, 0x96, 0xf9, 0xeb, 0xc6, 0x2a, 0xf8, 0xb6, 0x2c, 0xfe, 0x3a, 0x90, 0x14, 0x16, 0xd7, 0x8c,
    0x63, 0x24, 0x48, 0x1c, 0xdf, 0x30, 0x7d, 0xd5, 0x68, 0x3b,
];

const TEST_ECDSA_CA_SEC1: [u8; 65] = [
    0x04, 0x43, 0xec, 0x30, 0x91, 0xb2, 0x54, 0xba, 0x40, 0x07, 0x72, 0xbb, 0x6c, 0xcf, 0xb7, 0x23,
    0xca, 0x84, 0x84, 0xe5, 0x95, 0x60, 0x0a, 0xa1, 0xce, 0x69, 0x4d, 0x6b, 0x6a, 0x0e, 0x5c, 0x07,
    0xa0, 0x73, 0xfd, 0x34, 0xd8, 0x24, 0x69, 0x68, 0x01, 0x01, 0xd5, 0xa3, 0x7d, 0x5a, 0x49, 0x00,
    0xce, 0x8f, 0xcf, 0x07, 0x54, 0xe2, 0xa2, 0x8f, 0xbf, 0xfa, 0x9f, 0x4e, 0x2e, 0x1f, 0x3a, 0x74,
    0xac,
];

const TEST_ECDSA_LEAF_SEC1: [u8; 65] = [
    0x04, 0x70, 0xc0, 0xec, 0xf4, 0xc9, 0x96, 0x97, 0xe6, 0x05, 0x54, 0xe5, 0xf8, 0x4b, 0x65, 0xf0,
    0x9c, 0x6c, 0xc2, 0xb6, 0x1b, 0xd1, 0x7d, 0xef, 0x0c, 0x1d, 0x5c, 0x2d, 0x15, 0x56, 0x49, 0x12,
    0xa6, 0x22, 0xea, 0x62, 0x72, 0x08, 0x32, 0xff, 0xea, 0x4e, 0xa4, 0x18, 0x06, 0xa2, 0xb1, 0xd7,
    0xf6, 0x8e, 0x12, 0x2b, 0x91, 0x6b, 0xb8, 0x46, 0x60, 0x67, 0x2e, 0x0b, 0x86, 0xa9, 0x36, 0x96,
    0xc1,
];

const TEST_ECDSA_LEAF_CERT_DER: [u8; 353] = [
    0x30, 0x82, 0x01, 0x5d, 0x30, 0x82, 0x01, 0x03, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x04, 0x01,
    0x02, 0x03, 0x04, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x1d, 0x31, 0x1b, 0x30, 0x19, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x12, 0x54, 0x65, 0x73, 0x74,
    0x20, 0x45, 0x43, 0x44, 0x53, 0x41, 0x20, 0x50, 0x32, 0x35, 0x36, 0x20, 0x43, 0x41, 0x30, 0x1e,
    0x17, 0x0d, 0x32, 0x34, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17,
    0x0d, 0x33, 0x35, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x0f,
    0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x44, 0x6f, 0x63, 0x73, 0x30,
    0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x70, 0xc0, 0xec, 0xf4, 0xc9, 0x96,
    0x97, 0xe6, 0x05, 0x54, 0xe5, 0xf8, 0x4b, 0x65, 0xf0, 0x9c, 0x6c, 0xc2, 0xb6, 0x1b, 0xd1, 0x7d,
    0xef, 0x0c, 0x1d, 0x5c, 0x2d, 0x15, 0x56, 0x49, 0x12, 0xa6, 0x22, 0xea, 0x62, 0x72, 0x08, 0x32,
    0xff, 0xea, 0x4e, 0xa4, 0x18, 0x06, 0xa2, 0xb1, 0xd7, 0xf6, 0x8e, 0x12, 0x2b, 0x91, 0x6b, 0xb8,
    0x46, 0x60, 0x67, 0x2e, 0x0b, 0x86, 0xa9, 0x36, 0x96, 0xc1, 0xa3, 0x3f, 0x30, 0x3d, 0x30, 0x18,
    0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x11, 0x30, 0x0f, 0x82, 0x0d, 0x2a, 0x2e, 0x65, 0x78, 0x61,
    0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x6f, 0x72, 0x67, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
    0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30,
    0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x30, 0x07,
    0xc3, 0xec, 0xb2, 0x77, 0xd9, 0x05, 0xd0, 0xaa, 0xf2, 0x33, 0xf5, 0xe3, 0x5a, 0xb5, 0xf0, 0xfa,
    0x73, 0x29, 0x68, 0xc5, 0x0c, 0x8f, 0xfd, 0x25, 0x49, 0xc3, 0x4b, 0x8c, 0x08, 0xab, 0x02, 0x21,
    0x00, 0xe5, 0x36, 0x9a, 0x8d, 0x31, 0x38, 0x3e, 0x58, 0x45, 0xea, 0x03, 0xeb, 0xa4, 0xd5, 0xe3,
    0x39, 0xfb, 0x0c, 0x3b, 0xba, 0x7b, 0x31, 0x43, 0x3e, 0x51, 0x35, 0x6e, 0x36, 0x6b, 0x1a, 0x6f,
    0x0c,
];

const TEST_TLS13_ECDSA_FLIGHT: [u8; 446] = [
    0x0b, 0x00, 0x01, 0x6a, 0x00, 0x00, 0x01, 0x66, 0x00, 0x01, 0x61, 0x30, 0x82, 0x01, 0x5d, 0x30,
    0x82, 0x01, 0x03, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x04, 0x01, 0x02, 0x03, 0x04, 0x30, 0x0a,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x1d, 0x31, 0x1b, 0x30, 0x19,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x12, 0x54, 0x65, 0x73, 0x74, 0x20, 0x45, 0x43, 0x44, 0x53,
    0x41, 0x20, 0x50, 0x32, 0x35, 0x36, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x34, 0x30,
    0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x17, 0x0d, 0x33, 0x35, 0x30, 0x31,
    0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x44, 0x6f, 0x63, 0x73, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01,
    0x07, 0x03, 0x42, 0x00, 0x04, 0x70, 0xc0, 0xec, 0xf4, 0xc9, 0x96, 0x97, 0xe6, 0x05, 0x54, 0xe5,
    0xf8, 0x4b, 0x65, 0xf0, 0x9c, 0x6c, 0xc2, 0xb6, 0x1b, 0xd1, 0x7d, 0xef, 0x0c, 0x1d, 0x5c, 0x2d,
    0x15, 0x56, 0x49, 0x12, 0xa6, 0x22, 0xea, 0x62, 0x72, 0x08, 0x32, 0xff, 0xea, 0x4e, 0xa4, 0x18,
    0x06, 0xa2, 0xb1, 0xd7, 0xf6, 0x8e, 0x12, 0x2b, 0x91, 0x6b, 0xb8, 0x46, 0x60, 0x67, 0x2e, 0x0b,
    0x86, 0xa9, 0x36, 0x96, 0xc1, 0xa3, 0x3f, 0x30, 0x3d, 0x30, 0x18, 0x06, 0x03, 0x55, 0x1d, 0x11,
    0x04, 0x11, 0x30, 0x0f, 0x82, 0x0d, 0x2a, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e,
    0x6f, 0x72, 0x67, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30,
    0x00, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06,
    0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
    0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x30, 0x07, 0xc3, 0xec, 0xb2, 0x77, 0xd9,
    0x05, 0xd0, 0xaa, 0xf2, 0x33, 0xf5, 0xe3, 0x5a, 0xb5, 0xf0, 0xfa, 0x73, 0x29, 0x68, 0xc5, 0x0c,
    0x8f, 0xfd, 0x25, 0x49, 0xc3, 0x4b, 0x8c, 0x08, 0xab, 0x02, 0x21, 0x00, 0xe5, 0x36, 0x9a, 0x8d,
    0x31, 0x38, 0x3e, 0x58, 0x45, 0xea, 0x03, 0xeb, 0xa4, 0xd5, 0xe3, 0x39, 0xfb, 0x0c, 0x3b, 0xba,
    0x7b, 0x31, 0x43, 0x3e, 0x51, 0x35, 0x6e, 0x36, 0x6b, 0x1a, 0x6f, 0x0c, 0x00, 0x00, 0x0f, 0x00,
    0x00, 0x4c, 0x04, 0x03, 0x00, 0x48, 0x30, 0x46, 0x02, 0x21, 0x00, 0xbd, 0xe0, 0x10, 0x3c, 0x3b,
    0x97, 0x84, 0xab, 0x95, 0x04, 0x37, 0xd6, 0x4d, 0x83, 0x38, 0x9c, 0x43, 0x3a, 0xba, 0xe7, 0x63,
    0x5e, 0x09, 0xfe, 0x80, 0x9d, 0xac, 0x5a, 0x90, 0x38, 0x58, 0x5d, 0x02, 0x21, 0x00, 0xd7, 0x89,
    0x84, 0x3f, 0xe1, 0x37, 0xc7, 0xc5, 0xd9, 0x71, 0x7e, 0xfb, 0x96, 0x4c, 0x8a, 0x89, 0x4b, 0x22,
    0x8b, 0xd0, 0xdd, 0x92, 0x51, 0x58, 0x53, 0xae, 0xe5, 0x98, 0x64, 0xc6, 0xd8, 0xee,
];

#[test]
fn test_tls13_ecdsa_p256_0x0403_flight_and_webpki_x509() {
    use crate::tls_client::{
        extract_x509_p256_pubkey, verify_tls13_certificate_and_verify_msgs_with_ca,
        verify_tls13_certificate_verify_sig_scheme, verify_x509_cert_against_webpki,
        verify_x509_cert_signature_against_ca, write_tls13_signature_algorithms_ext, X509PublicKey,
        AMAZON_ROOT_CA_3_SPKI_DER, TLS_SIG_ECDSA_SECP256R1_SHA256, TLS_SIG_RSA_PSS_RSAE_SHA256,
    };

    const CERT_MSG_LEN: usize = 366;
    const CA_SIG_OFFSET_IN_CERT: usize = 282;
    const CV_SIG_OFFSET_IN_FLIGHT: usize = 374;

    let mut ext_buf = [0u8; 16];
    let ext_len = write_tls13_signature_algorithms_ext(&mut ext_buf);
    assert_eq!(ext_len, 16);
    assert_eq!(
        &ext_buf[..16],
        &[
            0x00, 0x0d, 0x00, 0x0c, 0x00, 0x0a, 0x04, 0x03, 0x05, 0x03, 0x08, 0x04, 0x08, 0x05,
            0x04, 0x01
        ]
    );

    assert!(verify_x509_cert_against_webpki(
        &TEST_AMAZON_ROOT_CA_3_CERT_DER
    ));
    assert!(verify_x509_cert_signature_against_ca(
        &TEST_AMAZON_ROOT_CA_3_CERT_DER,
        &AMAZON_ROOT_CA_3_SPKI_DER[26..91],
        0
    ));

    let extracted_leaf =
        extract_x509_p256_pubkey(&TEST_ECDSA_LEAF_CERT_DER).expect("leaf P-256 SPKI");
    assert_eq!(extracted_leaf, TEST_ECDSA_LEAF_SEC1);
    assert!(verify_x509_cert_signature_against_ca(
        &TEST_ECDSA_LEAF_CERT_DER,
        &TEST_ECDSA_CA_SEC1,
        0
    ));

    let ca_key = X509PublicKey::EcdsaP256 {
        sec1_uncompressed: TEST_ECDSA_CA_SEC1,
    };
    assert_eq!(
        verify_tls13_certificate_and_verify_msgs_with_ca(
            &TEST_TLS13_ECDSA_FLIGHT,
            b"docs.example.org",
            Some(&ca_key)
        ),
        Ok(1)
    );
    assert_eq!(
        verify_tls13_certificate_and_verify_msgs_with_ca(
            &TEST_TLS13_ECDSA_FLIGHT,
            b"evil.example.com",
            Some(&ca_key)
        ),
        Err(-1)
    );

    let mut bad_cv = TEST_TLS13_ECDSA_FLIGHT;
    bad_cv[CV_SIG_OFFSET_IN_FLIGHT + 6] ^= 0x20;
    assert_eq!(
        verify_tls13_certificate_and_verify_msgs_with_ca(
            &bad_cv,
            b"docs.example.org",
            Some(&ca_key)
        ),
        Err(-2)
    );

    let mut bad_ca = TEST_TLS13_ECDSA_FLIGHT;
    bad_ca[11 + CA_SIG_OFFSET_IN_CERT + 4] ^= 0x04;
    assert_eq!(
        verify_tls13_certificate_and_verify_msgs_with_ca(
            &bad_ca,
            b"docs.example.org",
            Some(&ca_key)
        ),
        Err(-3)
    );

    let leaf_pk = X509PublicKey::EcdsaP256 {
        sec1_uncompressed: TEST_ECDSA_LEAF_SEC1,
    };
    assert!(verify_tls13_certificate_verify_sig_scheme(
        TLS_SIG_ECDSA_SECP256R1_SHA256,
        &leaf_pk,
        &crate::tls_client::Sha256::digest(&TEST_TLS13_ECDSA_FLIGHT[..CERT_MSG_LEN]),
        &TEST_TLS13_ECDSA_FLIGHT[CV_SIG_OFFSET_IN_FLIGHT..]
    ));
    assert!(!verify_tls13_certificate_verify_sig_scheme(
        TLS_SIG_RSA_PSS_RSAE_SHA256,
        &leaf_pk,
        &crate::tls_client::Sha256::digest(&TEST_TLS13_ECDSA_FLIGHT[..CERT_MSG_LEN]),
        &TEST_TLS13_ECDSA_FLIGHT[CV_SIG_OFFSET_IN_FLIGHT..]
    ));
}

#[test]
fn test_ecdsa_p256_rfc6979_cavp_and_webpki_lookup() {
    use crate::tls_client::{
        ecdsa_p256_verify_sha256, ecdsa_p256_verify_sha256_raw, extract_x509_p256_pubkey,
        find_webpki_root_by_name, find_webpki_root_by_spki, Sha256, AMAZON_ROOT_CA_3_SPKI_DER,
        GLOBALSIGN_ECC_ROOT_R4_SPKI_DER, ISRG_ROOT_X1_SPKI_DER,
    };

    const RFC6979_P256_PUBKEY_SEC1: [u8; 65] = [
        0x04, 0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35,
        0x6d, 0x68, 0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60,
        0xf2, 0x9f, 0xb6, 0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9,
        0x56, 0x28, 0xbc, 0x64, 0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2,
        0x94, 0xd4, 0x46, 0x22, 0x99,
    ];
    const RFC6979_SAMPLE_R: [u8; 32] = [
        0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81,
        0xd6, 0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf,
        0x37, 0x16,
    ];
    const RFC6979_SAMPLE_S: [u8; 32] = [
        0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f,
        0x65, 0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a,
        0xcd, 0xa8,
    ];

    let mut der = [0u8; 72];
    der[0] = 0x30;
    der[1] = 0x46;
    der[2] = 0x02;
    der[3] = 0x21;
    der[4] = 0x00;
    der[5..37].copy_from_slice(&RFC6979_SAMPLE_R);
    der[37] = 0x02;
    der[38] = 0x21;
    der[39] = 0x00;
    der[40..72].copy_from_slice(&RFC6979_SAMPLE_S);

    let digest = Sha256::digest(b"sample");
    assert!(ecdsa_p256_verify_sha256(
        &RFC6979_P256_PUBKEY_SEC1,
        &digest,
        &der
    ));

    let mut bad_digest = digest;
    bad_digest[15] ^= 0x01;
    assert!(!ecdsa_p256_verify_sha256(
        &RFC6979_P256_PUBKEY_SEC1,
        &bad_digest,
        &der
    ));

    let mut bad_r = RFC6979_SAMPLE_R;
    bad_r[31] ^= 0x01;
    assert!(!ecdsa_p256_verify_sha256_raw(
        &RFC6979_P256_PUBKEY_SEC1,
        &digest,
        &bad_r,
        &RFC6979_SAMPLE_S
    ));
    let mut bad_s = RFC6979_SAMPLE_S;
    bad_s[0] ^= 0x02;
    assert!(!ecdsa_p256_verify_sha256_raw(
        &RFC6979_P256_PUBKEY_SEC1,
        &digest,
        &RFC6979_SAMPLE_R,
        &bad_s
    ));

    let zero32 = [0u8; 32];
    assert!(!ecdsa_p256_verify_sha256_raw(
        &RFC6979_P256_PUBKEY_SEC1,
        &digest,
        &zero32,
        &RFC6979_SAMPLE_S
    ));
    let n_be: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    assert!(!ecdsa_p256_verify_sha256_raw(
        &RFC6979_P256_PUBKEY_SEC1,
        &digest,
        &RFC6979_SAMPLE_R,
        &n_be
    ));

    let mut off_curve_pk = RFC6979_P256_PUBKEY_SEC1;
    off_curve_pk[64] ^= 0x01;
    assert!(!ecdsa_p256_verify_sha256(&off_curve_pk, &digest, &der));

    let isrg = find_webpki_root_by_name("ISRG Root X1").expect("ISRG Root X1 present");
    assert_eq!(isrg.spki_der, &ISRG_ROOT_X1_SPKI_DER);
    let amzn =
        find_webpki_root_by_spki(&AMAZON_ROOT_CA_3_SPKI_DER).expect("Amazon Root CA 3 present");
    assert_eq!(amzn.name, "Amazon Root CA 3");
    assert_eq!(
        &extract_x509_p256_pubkey(&GLOBALSIGN_ECC_ROOT_R4_SPKI_DER).unwrap()[..],
        &GLOBALSIGN_ECC_ROOT_R4_SPKI_DER[26..91]
    );
    assert!(find_webpki_root_by_name("GTS Root R1").is_some());
    assert!(find_webpki_root_by_name("DigiCert Global Root G2").is_some());
    assert!(find_webpki_root_by_name("ISRG Root X2").is_some());
    assert!(find_webpki_root_by_name("Unknown Root").is_none());
}

#[test]
fn test_origin_scoped_cookies_secure_flag_and_chunked_overflow_safety() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        reset_cookie_jar();

        // 1. Set Secure + Path-scoped cookie on https://docs.example.org/wiki/
        process_set_cookie_header_for_origin(
            b"session_id=secret123; Path=/wiki; Secure; HttpOnly",
            b"docs.example.org",
            b"/wiki/Main_Page",
            true,
        );
        // Cross-domain Set-Cookie attempt from evil.com for example.org MUST be rejected
        process_set_cookie_header_for_origin(
            b"hijack=1; Domain=example.org",
            b"evil.com",
            b"/",
            true,
        );
        // Domain-wide cookie on .example.org
        process_set_cookie_header_for_origin(
            b"WMF-Last-Access=17Nov; Domain=.example.org; Path=/",
            b"docs.example.org",
            b"/wiki/Main_Page",
            true,
        );

        let mut cbuf = [0u8; 256];
        // Same origin + HTTPS + matching path -> both cookies sent
        let n_https =
            write_cookie_header_for_origin(b"docs.example.org", b"/wiki/Rust", true, &mut cbuf);
        let s_https = core::str::from_utf8(&cbuf[..n_https]).unwrap();
        assert!(s_https.contains("session_id=secret123"));
        assert!(s_https.contains("WMF-Last-Access=17Nov"));
        assert!(!s_https.contains("hijack"));

        // Cleartext HTTP to same host/path -> Secure cookie MUST be withheld!
        let n_http =
            write_cookie_header_for_origin(b"docs.example.org", b"/wiki/Rust", false, &mut cbuf);
        let s_http = core::str::from_utf8(&cbuf[..n_http]).unwrap();
        assert!(!s_http.contains("session_id=secret123"));
        assert!(s_http.contains("WMF-Last-Access=17Nov"));

        // Different subdomain (meta.example.org) -> host-only session_id NOT sent, Domain=.example.org IS sent
        let n_sub =
            write_cookie_header_for_origin(b"meta.example.org", b"/wiki/Rust", true, &mut cbuf);
        let s_sub = core::str::from_utf8(&cbuf[..n_sub]).unwrap();
        assert!(!s_sub.contains("session_id=secret123"));
        assert!(s_sub.contains("WMF-Last-Access=17Nov"));

        // Unrelated origin (evil.com) -> 0 bytes written!
        assert_eq!(
            write_cookie_header_for_origin(b"evil.com", b"/wiki/Rust", true, &mut cbuf),
            0
        );

        // Non-matching path (/api/v1) -> /wiki cookie NOT sent
        let n_path =
            write_cookie_header_for_origin(b"docs.example.org", b"/api/v1", true, &mut cbuf);
        let s_path = core::str::from_utf8(&cbuf[..n_path]).unwrap();
        assert!(!s_path.contains("session_id=secret123"));
        assert!(s_path.contains("WMF-Last-Access=17Nov"));

        reset_cookie_jar();
    }

    // Oversized hex chunk size (usize::MAX) without complete body/terminator is rejected cleanly.
    let huge_chunk = b"FFFFFFFFFFFFFFFF\r\nhello";
    let mut out = [0u8; 32];
    assert_eq!(decode_chunked_body(huge_chunk, &mut out), 0);
}

#[test]
fn test_client_hello_sha256_suites_x25519_zero_check_and_hr_http_request() {
    use crate::tls_client::{build_tls13_client_hello, x25519_scalarmult};

    let mut ch = [0u8; 1024];
    let ch_len = build_tls13_client_hello(
        b"docs.example.org",
        &[0x11u8; 32],
        &[0x22u8; 32],
        &[0x33u8; 32],
        &mut ch,
    )
    .expect("ClientHello must build");
    // Cipher suites start at 4 + 2 + 32 + 1 + 32 = 71: length=6, [0x1301, 0x1302, 0x1303]
    assert_eq!(
        &ch[71..79],
        &[0x00, 0x06, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]
    );
    assert!(ch_len > 120);

    // Oversized hostname > 253 bytes must be rejected cleanly
    let huge_host = [b'a'; 300];
    assert!(build_tls13_client_hello(
        &huge_host,
        &[0x11u8; 32],
        &[0x22u8; 32],
        &[0x33u8; 32],
        &mut ch,
    )
    .is_none());

    // RFC 7748 low-order point [0u8; 32] produces all-zero shared secret -> x25519_scalarmult returns false!
    let mut shared_zero = [0xffu8; 32];
    assert!(!x25519_scalarmult(
        &mut shared_zero,
        &[0x42u8; 32],
        &[0x00u8; 32]
    ));
    assert_eq!(shared_zero, [0x00u8; 32]);

    // hr_http_request executes local /api/kernel/status and formats HTTP/1.1 200 OK headers + JSON body
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let url = b"http://127.0.0.1/api/kernel/status";
        let mut resp = [0u8; 4096];
        // Fail closed when both Origin and Referer are omitted (<meta name="referrer" content="no-referrer">).
        assert_eq!(
            hr_http_request(
                b"GET".as_ptr(),
                3,
                url.as_ptr(),
                url.len(),
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            ),
            0
        );
        let desktop_hdr = b"Origin: about:desktop\r\n";
        let n = hr_http_request(
            b"GET".as_ptr(),
            3,
            url.as_ptr(),
            url.len(),
            desktop_hdr.as_ptr(),
            desktop_hdr.len(),
            core::ptr::null(),
            0,
            resp.as_mut_ptr(),
            resp.len(),
        );
        assert!(n > 64);
        let resp_str = core::str::from_utf8(&resp[..n]).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp_str.contains("\r\n\r\n{\"arena_used_bytes\":"));
        assert!(resp_str.contains("\"vma_aslr_active\":true"));
        assert!(!resp_str.contains("\"vma_aslr_base\""));
    }
}

#[test]
fn test_dns_response_bounds_localhost_exact_and_no_fallback_cache_poisoning() {
    // 1. Exact localhost matching ("local.evil.com" has [0]=='l' and [4]=='l', MUST NOT match localhost!)
    assert!(is_exact_localhost(b"localhost"));
    assert!(is_exact_localhost(b"LOCALHOST."));
    assert!(!is_exact_localhost(b"local.evil.com"));
    assert!(!is_exact_localhost(b"localhost.evil.com"));

    // 2. Valid A-record DNS wire response
    let valid_dns: [u8; 45] = [
        0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // hdr (12)
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm',
        0x00, // qname (13)
        0x00, 0x01, 0x00, 0x01, // QTYPE=A, QCLASS=IN (4) -> 29
        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00,
        0x04, // RR hdr (12) -> 41
        93, 184, 216, 34, // RDATA (4) -> 45
    ];
    let mut cname_scratch = [0u8; 256];
    assert_eq!(
        parse_dns_response_packet(&valid_dns, 0x1234, &mut cname_scratch),
        DnsResponseOutcome::ResolvedIpv4(pack_ipv4_le(93, 184, 216, 34))
    );

    // 3. Adversarial OOB rdlength (0xFFFF) MUST return InvalidOrNoAnswer without OOB read
    let mut bad_rdlen = valid_dns;
    bad_rdlen[39] = 0xff;
    bad_rdlen[40] = 0xff;
    assert_eq!(
        parse_dns_response_packet(&bad_rdlen, 0x1234, &mut cname_scratch),
        DnsResponseOutcome::InvalidOrNoAnswer
    );

    // 4. Adversarial CNAME self-pointer loop (0xc0, 0x29 pointing to itself) MUST terminate safely
    let cname_loop: [u8; 43] = [
        0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0,
        0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x02, 0xc0, 0x29,
    ];
    assert_eq!(
        parse_dns_response_packet(&cname_loop, 0xabcd, &mut cname_scratch),
        DnsResponseOutcome::InvalidOrNoAnswer
    );

    // 5. Unresolvable / NXDOMAIN host returns 0 (never falls back to 10.0.2.2 or poisons DNS_CACHE)
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        reset_dns_cache();
        let host = b"local.evil.com";
        let resolved = resolve_hostname(host, host.len());
        assert_eq!(resolved, 0);
        assert_eq!(dns_cache_lookup(host, host.len()), None);
    }
}

#[test]
fn test_gate_r_sys_getrandom_csprng_non_lcg_and_efault_bounds() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        assert!(
            !crate::process::access_ok(2048, 16),
            "access_ok must reject null guard page (< 4096)"
        );
        *crate::__errno_location() = 0;
        assert_eq!(crate::process::syscall(318, 0, 16, 0, 0, 0, 0), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);
        *crate::__errno_location() = 0;
        assert_eq!(crate::process::syscall(318, 2048, 16, 0, 0, 0, 0), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);

        let mut out1 = [0u8; 32];
        let mut out2 = [0u8; 32];
        assert_eq!(
            crate::process::syscall(318, out1.as_mut_ptr() as usize, 32, 0, 0, 0, 0),
            32
        );
        assert_eq!(
            crate::process::syscall(318, out2.as_mut_ptr() as usize, 32, 0, 0, 0, 0),
            32
        );
        assert_ne!(out1, [0u8; 32]);
        assert_ne!(out1, out2);

        let mut old_lcg = [0u8; 32];
        let mut seed: u64 = 0x1234_5678_9abc_def0;
        for slot in &mut old_lcg {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *slot = (seed >> 33) as u8;
        }
        assert_ne!(
            out1, old_lcg,
            "SYS_getrandom must not use deterministic PRNG_SEED LCG"
        );

        // Verify SSOT MEM_USER_PML4_POOL (12_582_912) and EFAULT on socket/process syscalls with bad pointers
        assert_eq!(crate::process::elf_loader::MEM_USER_PML4_POOL, 12_582_912);
        assert_eq!(crate::process::elf_loader::MEM_BUDDY_METADATA, 12_386_304);
        for bad_addr in [0usize, 1024usize, (1usize << 47)] {
            assert_eq!(connect(100, bad_addr as *const u8, 16), -1);
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);
            assert_eq!(bind(100, bad_addr as *const u8, 16), -1);
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);
            assert_eq!(
                sendto(100, bad_addr as *const u8, 8, 0, core::ptr::null(), 0),
                -1
            );
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);
            assert_eq!(
                recvfrom(
                    100,
                    bad_addr as *mut u8,
                    8,
                    0,
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                -1
            );
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);
            if bad_addr != 0 {
                assert_eq!(
                    crate::process::wait4(-1, bad_addr as *mut i32, 1, core::ptr::null_mut()),
                    -1
                );
                assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);
            }
            assert_eq!(
                crate::process::execve(bad_addr as *const u8, core::ptr::null(), core::ptr::null()),
                -1
            );
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EFAULT);
        }
    }
}

#[test]
fn test_gate_r_kernel_api_local_host_enforcement_and_no_wildcard_cors() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let victim_pid = crate::kernel_proc::kernel_proc_spawn(b"gate_r_victim", 4096, 1);
        assert!(victim_pid > 2);

        let mut resp = [0u8; 4096];
        for bad_prefix in [
            &b"http://evil.example/api/kernel/proc/kill?pid="[..],
            &b"http://evil.example\\x/api/kernel/proc/kill?pid="[..],
        ] {
            let mut url = [0u8; 128];
            url[..bad_prefix.len()].copy_from_slice(bad_prefix);
            let mut nbuf = [0u8; 10];
            let pid_s = crate::format_u32(victim_pid, &mut nbuf);
            url[bad_prefix.len()..bad_prefix.len() + pid_s.len()].copy_from_slice(pid_s);
            let url_len = bad_prefix.len() + pid_s.len();

            let n = hr_http_request(
                b"GET".as_ptr(),
                3,
                url.as_ptr(),
                url_len,
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            );
            assert_eq!(n, 0, "Remote host must never reach /api/kernel/proc/kill");
        }

        // Victim must STILL be alive because both remote kill attempts were refused!
        assert!(
            crate::kernel_proc::kernel_proc_set_state(victim_pid, 2, 0),
            "Victim process must still exist after blocked remote /api/kernel/proc/kill"
        );

        // Bare local request without Origin/Referer fails closed; trusted desktop origin succeeds
        // WITHOUT emitting Access-Control-Allow-Origin: *.
        let mut local_kill = [0u8; 128];
        let pfx = b"http://10.0.2.2/api/kernel/proc/kill?pid=";
        local_kill[..pfx.len()].copy_from_slice(pfx);
        let mut nbuf = [0u8; 10];
        let pid_s = crate::format_u32(victim_pid, &mut nbuf);
        local_kill[pfx.len()..pfx.len() + pid_s.len()].copy_from_slice(pid_s);
        assert_eq!(
            hr_http_request(
                b"GET".as_ptr(),
                3,
                local_kill.as_ptr(),
                pfx.len() + pid_s.len(),
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            ),
            0
        );
        assert!(crate::kernel_proc::kernel_proc_set_state(victim_pid, 2, 0));
        let desktop_hdr = b"Origin: about:desktop\r\n";
        let n_ok = hr_http_request(
            b"POST".as_ptr(),
            4,
            local_kill.as_ptr(),
            pfx.len() + pid_s.len(),
            desktop_hdr.as_ptr(),
            desktop_hdr.len(),
            core::ptr::null(),
            0,
            resp.as_mut_ptr(),
            resp.len(),
        );
        assert!(n_ok > 64);
        let ok_str = core::str::from_utf8(&resp[..n_ok]).unwrap();
        assert!(!ok_str.contains("Access-Control-Allow-Origin"));
        assert!(!crate::kernel_proc::kernel_proc_set_state(victim_pid, 2, 0));

        // VNET /api/kernel/status requires trusted origin and omits Access-Control-Allow-Origin: *
        let vfd = vnet_socket();
        assert_eq!(vnet_connect(vfd), 0);
        let vreq =
            b"GET /api/kernel/status HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: about:desktop\r\n\r\n";
        assert!(vnet_send(vfd, vreq.as_ptr(), vreq.len()) > 0);
        let vn = vnet_recv(vfd, resp.as_mut_ptr(), resp.len());
        assert!(vn > 32);
        let vstr = core::str::from_utf8(&resp[..vn as usize]).unwrap();
        assert!(!vstr.contains("Access-Control-Allow-Origin"));
        assert_eq!(vnet_close(vfd), 0);
    }
}

#[test]
fn test_gate_r_canonical_kernel_api_path_truncation_dotseg_and_pct_isolation() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        crate::test_mocks::clear_mock_http_response();
        reset_dns_cache();
        let victim_pid = crate::kernel_proc::kernel_proc_spawn(b"canon_victim", 4096, 1);
        assert!(victim_pid > 2);

        assert!(is_kernel_api_endpoint_path(b"//api/kernel/proc/kill?pid=1"));
        assert!(is_kernel_api_endpoint_path(b"/foo/../api/kernel/proc/kill"));
        assert!(is_kernel_api_endpoint_path(b"/%2fapi/%6bernel/proc/kill"));
        assert!(is_kernel_api_endpoint_path(b"/API/KERNEL/status"));
        assert!(is_kernel_api_endpoint_path(b"/a/b/../../api/status?x=1"));
        assert!(is_kernel_api_endpoint_path(b"/api/telemetry#frag"));
        assert!(!is_kernel_api_endpoint_path(b"/wiki/Main_Page"));
        assert!(!is_kernel_api_endpoint_path(b"/api/v1/items"));

        let long_url = alloc::format!(
            "http://evil.example//api/kernel/proc/kill?pid={victim_pid}&pad={}",
            "A".repeat(2200)
        );
        let mut resp = [0u8; 4096];
        assert_eq!(
            hr_http_fetch_single(
                long_url.as_ptr(),
                long_url.len(),
                resp.as_mut_ptr(),
                resp.len()
            ),
            0
        );

        for raw_url in [
            alloc::format!("http://evil.example/foo/../api/kernel/proc/kill?pid={victim_pid}"),
            alloc::format!("http://evil.example/%2fapi/%6bernel/proc/kill?pid={victim_pid}"),
            alloc::format!("http://evil.example/API/KERNEL/proc/kill?pid={victim_pid}"),
        ] {
            crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS = 0;
            let n = hr_http_request(
                b"GET".as_ptr(),
                3,
                raw_url.as_ptr(),
                raw_url.len(),
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            );
            assert_eq!(n, 0, "Remote kernel API variant must return 0: {raw_url}");
            assert_eq!(
                core::ptr::read(&raw const crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS),
                0
            );
        }

        let mut status_out = [0u8; 4096];
        let dot_path = alloc::format!("/foo/../api/kernel/proc/kill?pid={victim_pid}");
        assert!(
            crate::kernel_proc::handle_kernel_api_path(dot_path.as_bytes(), &mut status_out)
                .is_none()
        );
        assert!(crate::kernel_proc::handle_kernel_api_path(
            b"/api/kernel/status\0injected",
            &mut status_out
        )
        .is_none());
        assert!(
            crate::kernel_proc::kernel_proc_set_state(victim_pid, 2, 0),
            "Victim process must survive all canonicalization bypass attempts"
        );
        assert!(crate::kernel_proc::kernel_proc_kill(victim_pid));
    }
}

#[test]
fn test_gate_r_cross_origin_redirect_to_local_kernel_api_blocked() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        reset_dns_cache();
        dns_cache_insert(b"evil.example", 12, pack_ipv4_le(93, 184, 216, 34));
        let victim_pid = crate::kernel_proc::kernel_proc_spawn(b"redir_victim", 4096, 1);
        assert!(victim_pid > 2);

        let mut resp = [0u8; 4096];
        for loc in [
            alloc::format!("http://127.0.0.1/api/kernel/proc/kill?pid={victim_pid}"),
            alloc::format!("http://10.0.2.2/api/kernel/proc/kill?pid={victim_pid}"),
            alloc::format!("http://localhost/foo/../api/kernel/proc/kill?pid={victim_pid}"),
            alloc::string::String::from("http://0.0.0.0/index.html"),
            alloc::string::String::from("http://[::1]/index.html"),
        ] {
            let mock_302 = alloc::format!(
                "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            crate::test_mocks::arm_mock_http_response(mock_302.as_bytes());
            let start_url = b"http://evil.example/bounce";
            let n = hr_http_request(
                b"GET".as_ptr(),
                3,
                start_url.as_ptr(),
                start_url.len(),
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            );
            assert_eq!(n, 0, "Cross-origin redirect to {loc} must be blocked");
        }

        assert!(
            crate::kernel_proc::kernel_proc_set_state(victim_pid, 2, 0),
            "Victim must remain alive after blocked 302 SSRF redirects"
        );
        crate::test_mocks::clear_mock_http_response();
        reset_dns_cache();
        assert!(crate::kernel_proc::kernel_proc_kill(victim_pid));
    }
}

#[test]
fn test_gate_r_split_send_missing_host_and_origin_header_isolation() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let victim_pid = crate::kernel_proc::kernel_proc_spawn(b"split_victim", 4096, 1);
        assert!(victim_pid > 2);
        let mut resp = [0u8; 4096];

        // 1. Split vnet_send: chunk 1 request line, chunk 2 evil Host header
        let vfd = vnet_socket();
        assert_eq!(vnet_connect(vfd), 0);
        let c1 = alloc::format!("GET /api/kernel/proc/kill?pid={victim_pid} HTTP/1.1\r\n");
        let c2 = b"Host: evil.example\r\n\r\n";
        assert_eq!(vnet_send(vfd, c1.as_ptr(), c1.len()), c1.len() as isize);
        assert_eq!(vnet_recv(vfd, resp.as_mut_ptr(), resp.len()), 0);
        assert_eq!(vnet_send(vfd, c2.as_ptr(), c2.len()), c2.len() as isize);
        assert_eq!(vnet_close(vfd), 0);

        // 2. Missing Host: HTTP/1.0 request on VNET
        let vfd2 = vnet_socket();
        assert_eq!(vnet_connect(vfd2), 0);
        let no_host = alloc::format!("GET /api/kernel/proc/kill?pid={victim_pid} HTTP/1.0\r\n\r\n");
        assert!(vnet_send(vfd2, no_host.as_ptr(), no_host.len()) > 0);
        assert_eq!(vnet_close(vfd2), 0);

        // 3. Origin: http://evil.example and Origin: null on hr_http_request & VNET
        let local_url = alloc::format!("http://127.0.0.1/api/kernel/proc/kill?pid={victim_pid}");
        for bad_hdr in [
            &b"Origin: http://evil.example\r\n"[..],
            &b"Origin: null\r\n"[..],
        ] {
            let n = hr_http_request(
                b"GET".as_ptr(),
                3,
                local_url.as_ptr(),
                local_url.len(),
                bad_hdr.as_ptr(),
                bad_hdr.len(),
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            );
            assert_eq!(n, 0, "Disallowed Origin header must block kernel API");

            let vfd_o = vnet_socket();
            assert_eq!(vnet_connect(vfd_o), 0);
            let vreq = alloc::format!(
                "GET /api/kernel/proc/kill?pid={victim_pid} HTTP/1.1\r\nHost: 127.0.0.1\r\n{}\r\n",
                core::str::from_utf8(bad_hdr).unwrap()
            );
            assert!(vnet_send(vfd_o, vreq.as_ptr(), vreq.len()) > 0);
            assert_eq!(vnet_close(vfd_o), 0);
        }

        assert!(
            crate::kernel_proc::kernel_proc_set_state(victim_pid, 2, 0),
            "Victim must survive split send, missing Host, and evil/null Origin"
        );

        // 4. Direct kernel_tcp_send: >1,400-byte padded evil Host, missing Host, and Origin: null blocked
        let kfd = socket(2, 1, 0);
        let k_idx = (kfd - KERNEL_FD_BASE) as usize;
        kern_write_u32(
            MEM_SOCKET_TABLE + k_idx * KERN_SOCKET_ENTRY_SIZE,
            SOCK_STATE_ESTABLISHED,
        );
        SOCKET_PEER_IPS[k_idx] = [10, 0, 2, 2];
        let padded_evil = alloc::format!(
            "GET /api/kernel/proc/kill?pid={victim_pid}&pad={} HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            "B".repeat(1600)
        );
        crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS = 0;
        assert_eq!(
            kernel_tcp_send(kfd, padded_evil.as_ptr(), padded_evil.len()),
            padded_evil.len() as isize
        );
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS),
            0
        );
        let krx = kernel_tcp_recv(kfd, resp.as_mut_ptr(), resp.len());
        assert!(krx > 0 && resp[..krx as usize].starts_with(b"HTTP/1.1 403"));
        assert!(crate::kernel_proc::kernel_proc_set_state(victim_pid, 2, 0));

        // 5. Unauthenticated loopback Origin (or GET on mutating route) fails closed; POST with
        // valid X-HROS-Cap token succeeds cleanly.
        let bare_loop = b"Origin: http://127.0.0.1:18080\r\n";
        assert_eq!(
            hr_http_request(
                b"POST".as_ptr(),
                4,
                local_url.as_ptr(),
                local_url.len(),
                bare_loop.as_ptr(),
                bare_loop.len(),
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            ),
            0
        );
        let mut cap_buf = [0u8; 32];
        let cap_hex = kernel_api_cap_token_hex(&mut cap_buf);
        let cap_str = core::str::from_utf8(cap_hex).unwrap();
        let auth_hdr =
            alloc::format!("Origin: http://127.0.0.1:18080\r\nX-HROS-Cap: {cap_str}\r\n");
        assert_eq!(
            hr_http_request(
                b"GET".as_ptr(),
                3,
                local_url.as_ptr(),
                local_url.len(),
                auth_hdr.as_ptr(),
                auth_hdr.len(),
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            ),
            0
        );
        let n_local_origin = hr_http_request(
            b"POST".as_ptr(),
            4,
            local_url.as_ptr(),
            local_url.len(),
            auth_hdr.as_ptr(),
            auth_hdr.len(),
            core::ptr::null(),
            0,
            resp.as_mut_ptr(),
            resp.len(),
        );
        assert!(n_local_origin > 64);
        assert!(!crate::kernel_proc::kernel_proc_set_state(victim_pid, 2, 0));
        close_kernel_socket(kfd);
    }
}

#[test]
fn test_gate_r_redirect_ssrf_leading_zero_numeric_ipv6_and_uppercase_blocked() {
    let _guard = crate::test_mocks::lock_test();
    for local_host in [
        &b"0127.0.0.1"[..],
        &b"10.00.2.2"[..],
        &b"10.00.2.2:18080"[..],
        &b"0.0.0.00"[..],
        &b"0177.0.0.1"[..],
        &b"2130706433"[..],
        &b"167772674"[..],
        &b"0x7f000001"[..],
        &b"[::ffff:127.0.0.1]"[..],
        &b"::ffff:127.0.0.1"[..],
        &b"[::ffff:10.0.2.2]"[..],
        &b"[::ffff:0.0.0.0]"[..],
        &b"0:0:0:0:0:0:0:1"[..],
        &b"sub.localhost"[..],
        &b"sub.localhost."[..],
        &b"%31%32%37.0.0.1"[..],
        &b"169.254.169.254"[..],
    ] {
        assert!(
            is_any_local_redirect_host(local_host),
            "Expected local redirect host classification for {:?}",
            core::str::from_utf8(local_host)
        );
    }
    for public_host in [
        &b"evil.example"[..],
        &b"docs.example.org"[..],
        &b"93.184.216.34"[..],
        &b"[2606:4700:4700::1111]"[..],
    ] {
        assert!(
            !is_any_local_redirect_host(public_host),
            "Expected public host classification for {:?}",
            core::str::from_utf8(public_host)
        );
    }

    unsafe {
        reset_dns_cache();
        dns_cache_insert(b"evil.example", 12, pack_ipv4_le(93, 184, 216, 34));
        let start_url = b"http://evil.example/bounce";
        let mut resp = [0u8; 8192];

        for loc in [
            "http://0127.0.0.1/index.html",
            "http://10.00.2.2:18080/index.html",
            "http://0.0.0.00/index.html",
            "//0127.0.0.1/index.html",
            "http://2130706433/index.html",
            "http://0x7f000001/index.html",
            "http://0177.0.0.1/index.html",
            "http://[::ffff:127.0.0.1]/index.html",
            "HTTP://127.0.0.1/index.html",
            "HTTPS://127.0.0.1/api/kernel/status",
        ] {
            let mock_302 = alloc::format!(
                "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            crate::test_mocks::arm_mock_http_response(mock_302.as_bytes());
            let n_req = hr_http_request(
                b"GET".as_ptr(),
                3,
                start_url.as_ptr(),
                start_url.len(),
                core::ptr::null(),
                0,
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            );
            assert_eq!(n_req, 0, "hr_http_request must block redirect to {loc}");

            crate::test_mocks::arm_mock_http_response(mock_302.as_bytes());
            let n_fetch = hr_http_fetch_libc(
                start_url.as_ptr(),
                start_url.len(),
                resp.as_mut_ptr(),
                resp.len(),
            );
            assert_eq!(
                n_fetch, 0,
                "hr_http_fetch_libc must block redirect to {loc}"
            );
        }
        crate::test_mocks::clear_mock_http_response();
        reset_dns_cache();
    }
}

unsafe fn exec_test_get_request(url: &[u8], resp: &mut [u8]) -> usize {
    hr_http_request(
        b"GET".as_ptr(),
        3,
        url.as_ptr(),
        url.len(),
        core::ptr::null(),
        0,
        core::ptr::null(),
        0,
        resp.as_mut_ptr(),
        resp.len(),
    )
}

#[test]
fn test_gate_r_dns_rebinding_redirect_to_local_dest_ip_blocked() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let start_url = b"http://evil.example/bounce";
        let rebind_host = b"rebind.evil.example";
        let mock_302 = b"HTTP/1.1 302 Found\r\nLocation: http://rebind.evil.example/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let dot_302 = b"HTTP/1.1 302 Found\r\nLocation: http://rebind.evil.example./secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let mut resp = [0u8; 8192];

        for rebind_ip in [
            pack_ipv4_le(127, 0, 0, 1),
            pack_ipv4_le(10, 0, 2, 2),
            pack_ipv4_le(0, 0, 0, 1),
            pack_ipv4_le(169, 254, 169, 254),
        ] {
            reset_dns_cache();
            dns_cache_insert(b"evil.example", 12, pack_ipv4_le(93, 184, 216, 34));
            dns_cache_insert(rebind_host, rebind_host.len(), rebind_ip);

            crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS = 0;
            crate::test_mocks::arm_mock_http_response(mock_302);
            assert_eq!(
                exec_test_get_request(start_url, &mut resp),
                0,
                "DNS-rebound hr_http_request must return 0"
            );
            assert_eq!(
                core::ptr::read(&raw const crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS),
                1,
                "Redirect hop to DNS-rebound local IP must send zero packets"
            );

            crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS = 0;
            crate::test_mocks::arm_mock_http_response(mock_302);
            let n_fetch = hr_http_fetch_libc(
                start_url.as_ptr(),
                start_url.len(),
                resp.as_mut_ptr(),
                resp.len(),
            );
            assert_eq!(n_fetch, 0, "DNS-rebound hr_http_fetch_libc must return 0");
            assert_eq!(
                core::ptr::read(&raw const crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS),
                1
            );

            crate::test_mocks::arm_mock_http_response(dot_302);
            assert_eq!(exec_test_get_request(start_url, &mut resp), 0);
        }

        assert_eq!(resolve_hostname_opt(b"localhost"), Some([127, 0, 0, 1]));
        assert_eq!(resolve_hostname_opt(b"unseeded-external.example"), None);

        // Legitimate external->external redirect to a public IPv4 address remains allowed
        reset_dns_cache();
        dns_cache_insert(b"evil.example", 12, pack_ipv4_le(93, 184, 216, 34));
        dns_cache_insert(
            b"external-landing.example",
            24,
            pack_ipv4_le(93, 184, 216, 35),
        );
        let ext_302 = b"HTTP/1.1 302 Found\r\nLocation: http://external-landing.example/index.html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        crate::test_mocks::arm_mock_http_response(ext_302);
        assert!(
            exec_test_get_request(start_url, &mut resp) > 0,
            "External public-IP redirect must still work"
        );

        crate::test_mocks::clear_mock_http_response();
        reset_dns_cache();
    }
}

#[test]
fn test_gate_r_uppercase_scheme_resolve_relative_url_and_url_parse() {
    let mut out = [0u8; 256];
    let base_http = b"http://evil.example/dir/bounce";

    let n1 = resolve_relative_url(base_http, b"HTTP://127.0.0.1/index.html", &mut out);
    assert_eq!(&out[..n1], b"HTTP://127.0.0.1/index.html");

    let n2 = resolve_relative_url(base_http, b"HTTPS://127.0.0.1/api/kernel/status", &mut out);
    assert_eq!(&out[..n2], b"HTTPS://127.0.0.1/api/kernel/status");

    let n3 = resolve_relative_url(base_http, b"HtTp://0127.0.0.1/secret", &mut out);
    assert_eq!(&out[..n3], b"HtTp://0127.0.0.1/secret");

    let base_upper_https = b"HTTPS://docs.example.org/wiki/Main_Page";
    let n4 = resolve_relative_url(base_upper_https, b"//cdn.example.org/style.css", &mut out);
    assert_eq!(&out[..n4], b"https://cdn.example.org/style.css");

    let n5 = resolve_relative_url(base_upper_https, b"/w/load.php", &mut out);
    assert_eq!(&out[..n5], b"HTTPS://docs.example.org/w/load.php");

    let base_upper_http = b"HTTP://example.com/foo/bar/page.html";
    let n6 = resolve_relative_url(base_upper_http, b"/root.css", &mut out);
    assert_eq!(&out[..n6], b"HTTP://example.com/root.css");

    let n7 = resolve_relative_url(base_upper_http, b"sub.css", &mut out);
    assert_eq!(&out[..n7], b"HTTP://example.com/foo/bar/sub.css");

    let p_upper_http = parse_http_or_https_url(b"HTTP://0127.0.0.1:8080/index.html").unwrap();
    assert!(!p_upper_http.is_https);
    assert_eq!(p_upper_http.host, b"0127.0.0.1");
    assert_eq!(p_upper_http.port, 8080);
    assert_eq!(p_upper_http.path, b"/index.html");

    let p_upper_https =
        parse_http_or_https_url(b"HTTPS://[::ffff:127.0.0.1]:8443/api/kernel/status").unwrap();
    assert!(p_upper_https.is_https);
    assert_eq!(p_upper_https.host, b"[::ffff:127.0.0.1]");
    assert_eq!(p_upper_https.port, 8443);
    assert_eq!(p_upper_https.path, b"/api/kernel/status");

    assert!(parse_http_or_https_url(b"http://127.0.0.1:80@evil.example/foo").is_none());
}
