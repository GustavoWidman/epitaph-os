//! A handshake, a cookie and three packets as wireguard-go makes them, with
//! its random bytes and its clock held still.

use std::{sync::Arc, time::Duration};

use net::Instant;
use wireguard::{
    cookie::{Admission, Checker, Signer, Source},
    handshake::{Handshake, Identity, Opened},
    message::{Cookie, Data, Initiation, Response},
    public_key,
    transport::Keypair,
    PublicKey, Secret,
};

fn hex<const N: usize>(digits: &str) -> [u8; N] {
    bytes(digits).try_into().unwrap()
}

fn bytes(digits: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&digits[at..at + 2], 16).unwrap();
    (0..digits.len()).step_by(2).map(digit).collect()
}

const PRIVATE: [&str; 2] = [
    "0002030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f60",
    "c8c7c6c5c4c3c2c1c0bfbebdbcbbbab9b8b7b6b5b4b3b2b1b0afaeadacabaa69",
];
const PUBLIC: [&str; 2] = [
    "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c",
    "8dafcfeeae9045ee9a78d78a99fcf32e7781e441eb073096c342b8e2dcc3b612",
];
const PRESHARED: &str = "000306090c0f1215181b1e2124272a2d303336393c3f4245484b4e5154575a5d";
const EPHEMERAL: [&str; 2] = [
    "0024b58ab38081869f1c8dc2cbf8d93e371465fae37031f6cf0c3d32fbe8896e",
    "7054a53a23b071360f4c7d723b28c9eea74455aa53a021a63f3c2de26b18795e",
];
const INDEX: [u32; 2] = [0x6a15_0467, 0x7e19_380b];
/// The timestamp in [`INITIATION`], as time since 1970.
const WALL: Duration = Duration::new(0x6b2a_0605 - 10, 0x1700_0000);
const INITIATION: &str = "\
    010000006704156adebf48dc2e83f64e1abc35f8806da42523b58293dbeb5604cf10636c42a6f54e\
    e8a0c30c98e8c53157903bc4b80892b23d45652180bd0a77e328f063a574dae50958c14cdaf264ca\
    c613c2a9bf60ffdd4dba0bf58eec67ea03b1b5345b7230770c3e1042853209264fe9b9f9e664f000\
    58cbed2498b576750530a7f4";
const SECRET: &str = "092ee78495ea93e061e67f7c6d22ab58b99e1774455ac3d01156af6c1d92db48";
const COOKIE: &str = "\
    030000006704156a690e4764f5caf3c0c1c6df5ccd020b38197e7754a53a23b0f30bae79dae207ea\
    81d7eff9b24dc1d5e941d2fd936d2b68d94f5757947cb036";
/// The second code of the same initiation, with the cookie.
const WITH_COOKIE: &str = "a45a1f77599e67ec199961c35cc93819";
const RESPONSE: &str = "\
    020000000b38197e6704156a7499a72faa982b30c6af42e8c951ec4fbc78c5a10b2cb6b5315cacf7\
    2ba8d2390802ee35e4646efa49b5781016d9f4cb13a2fbbbc0a7dade19d51a26ea7f0349";
const FIRST: &str = "\
    040000000b38197e0000000000000000fe0a2aaf80ef7acffaa2c9fa1f50893cc15a56e0686922f0\
    8e8eb6de8b73cf72";
const KEEPALIVE: &str = "040000000b38197e0100000000000000e396e0a0517ad38175a7794a4a66c5dc";
const BACK: &str = "\
    040000006704156a050403020100000095787164972348b8339bccc8fdf02774a14e0c34031bade7\
    e8426d6958e2d8bb3e7b67916a75290195e340548b64f94777e859a5b3345a53d1840aaeac9ffbef\
    1a6e4ea87545336050c857ac19e707f2b4baff5f525373136447900e2e7f76ecb36598eed65d5ad1\
    cf0426aa19758005d7399755258b66710a0ce83dcd0d38e7fc03f790b680c6e6e6b8c84f80e2300e\
    cbb2cc8491d1d2";

const NOW: Instant = Instant(1_000_000_000);

fn identity(which: usize) -> Identity {
    Identity::new(&Secret::copy(&hex(PRIVATE[which]))).unwrap()
}

fn ephemeral(which: usize) -> Secret<32> {
    Secret::copy(&hex(EPHEMERAL[which]))
}

/// The handshake of one with the other.
fn handshake(which: usize) -> Handshake {
    let mut handshake = Handshake::new(hex(PUBLIC[1 - which]));
    handshake.preshare(Secret::copy(&hex(PRESHARED)));
    handshake
}

/// A message without its codes, and with none.
fn without_codes(digits: &str) -> Vec<u8> {
    let mut message = bytes(digits);
    message.truncate(message.len() - 16);
    message.extend([0; 32]);
    message
}

fn whole(digits: &str) -> Vec<u8> {
    let mut message = bytes(digits);
    message.extend([0; 16]);
    message
}

/// Both sides, by the recorded messages.
fn keypairs() -> [Keypair; 2] {
    let mut one = handshake(0);
    let mut two = handshake(1);
    let sent = one.initiate(&identity(0), INDEX[0], &ephemeral(0), WALL);
    assert_eq!(sent.unwrap().write()[..], without_codes(INITIATION));

    let initiation = Initiation::read(whole(INITIATION)[..].try_into().unwrap());
    let opened = Opened::new(&identity(1), initiation).unwrap();
    assert_eq!(opened.from, hex::<32>(PUBLIC[0]));
    assert!(two.accept(&identity(1), opened, NOW));
    let (response, second) = two.respond(INDEX[1], &ephemeral(1), NOW).unwrap();
    assert_eq!(response.write()[..], without_codes(RESPONSE));

    let response = Response::read(whole(RESPONSE)[..].try_into().unwrap());
    let sent = one.sent(&response).unwrap();
    let first = sent.answered(&identity(0), &response, NOW).unwrap();
    assert!(one.complete(&first));
    [first, second]
}

#[test]
fn the_handshake_is_the_same() {
    let public = [0, 1].map(|which| *identity(which).public());
    assert_eq!(public, PUBLIC.map(hex::<32>));
    keypairs();
}

/// A side that was someone else before has nothing left of that.
#[test]
fn a_new_identity_shakes_hands_as_itself() {
    let other = Identity::new(&Secret::copy(&[7; 32])).unwrap();
    let mut one = handshake(0);
    let initiate = |one: &mut Handshake, identity: &Identity| {
        let sent = one.initiate(identity, INDEX[0], &ephemeral(0), WALL);
        sent.unwrap().write()[..].to_vec()
    };
    assert_ne!(initiate(&mut one, &other), without_codes(INITIATION));
    assert_eq!(initiate(&mut one, &identity(0)), without_codes(INITIATION));
}

#[test]
fn packets_are_the_same() {
    let [first, second] = keypairs().map(Arc::new);
    let text = b"a longer text, ".repeat(9);
    let packets = [
        (&first, &second, 0, &b"sixteen bytes ok"[..], FIRST),
        (&first, &second, 1, b"", KEEPALIVE),
        (&second, &first, 0x01_0203_0405, &text, BACK),
    ];
    for (from, to, counter, text, recorded) in packets {
        let mut packet = [&[0; 16], text, &[0; 16]].concat();
        from.seal(counter, &mut packet);
        assert_eq!(packet, bytes(recorded));
        let (header, sealed) = packet.split_first_chunk_mut().unwrap();
        let header = Data::read(header);
        assert_eq!((header.receiver, header.counter), (to.local(), counter));
        assert_eq!(to.open(counter, sealed).unwrap(), text);
    }
}

#[test]
fn codes_and_the_cookie_are_the_same() {
    let public: [PublicKey; 2] = PUBLIC.map(hex);
    let source = Source {
        address: "192.168.13.37".parse().unwrap(),
        port: 0x1f90,
    };
    let checker = Checker::new(&public[1], Secret::copy(&hex(SECRET)), NOW);
    let mut signer = Signer::new(&public[1]);
    let mut message = without_codes(INITIATION);
    signer.sign(&mut message, NOW);
    assert_eq!(message, whole(INITIATION));
    let admit = |message: &[u8]| checker.admit(message, &source, true, || true);
    assert_eq!(admit(&message), Admission::Cookie);

    let cookie = Cookie::read(&hex(COOKIE));
    let reply = checker.reply(&message, INDEX[0], &source, cookie.nonce);
    assert_eq!(reply.unwrap(), cookie);
    assert!(signer.take(&cookie, NOW));
    signer.sign(&mut message, NOW);
    assert_eq!(message, bytes(&[INITIATION, WITH_COOKIE].concat()));
    assert_eq!(admit(&message), Admission::Take);

    let mut signer = Signer::new(&public[0]);
    let mut message = without_codes(RESPONSE);
    signer.sign(&mut message, NOW);
    assert_eq!(message, whole(RESPONSE));
}

/// The vector of RFC 7748, section 6.1.
#[test]
fn a_public_key_is_that_of_the_rfc() {
    let private = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
    let public = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a";
    assert_eq!(public_key(&Secret::copy(&hex(private))), hex::<32>(public));
}
