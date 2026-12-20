// SPDX-License-Identifier: MIT OR Apache-2.0
//! Broken input: valid blobs, store files, HPKE envelopes, keys, signatures,
//! hex, base64 and a PHC string are broken at random places and handed to the
//! functions that read them, and none of them may panic or take more than 5
//! seconds; what a call answers is not checked. Each run draws a new seed and
//! so tries new inputs. A failure prints its seed, and
//! `KRYPTO_MUTATION_SEED=<seed> cargo test --test mutation` repeats it exactly.

#![cfg(feature = "crypto")]

use std::io::Write;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use krypto::{
    base64, exchange, hex, hpke, password, sign, MasterKey, SecretBuf, SecretStore, SecretString,
};

/// The longest one call may take.
const SLOW: Duration = Duration::from_secs(5);

/// RFC 8032 §7.1 TEST 2: public key and signature of the one-byte message 0x72.
const ED25519_PUBLIC: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
const ED25519_SIG: &str = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                           085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";
/// RFC 6979 A.2.5: the P-256 public key (SEC1) and the DER signature of "sample".
const P256_PUBLIC: &str = "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
                           7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299";
const P256_SIG: &str = "3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
                        022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";
/// RFC 10073, Appendix E, id-MLDSA65-Ed25519-SHA512: the message, the
/// context, the public key and the signature with the context.
const HYBRID_M: &str = "\
    54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e";
const HYBRID_CTX: &str = "\
    546865206c65746861726769632c20636f6c6f726c65737320646f67207361742062656e656174682074686520656e65\
    7267657469632c2073746174696f6e61727920666f782e";
const HYBRID_PK: &str = "\
    9491ea15c863e26fa3c4ba30e00446cff560af06b486922b3cc813381c7a0e8b8f99d3b43fcf2e9c258c0ed1b8645911\
    02482191d5f3b0d4cda97ccdc2cfcfca90f8c3cea5f8a38607f0eb00931964afd8de7762e8ff8640f6ec3aeff2a1a1db\
    89214f6f5839e0f07d1763f1b4d8f622f0f05e6c7ff7ac1e230a5ffc580acdb7b94ba000f3019f4be079e58574ffff8f\
    976c4f3a21a3b3a7fe5e222bc22d5a2ec9b5b118d3d9952a9d71971b02b709b3850e74f2ade47865196b095bd3018b64\
    92110c65b0fb34c2fa1e10fa2e9c9101f766f0329cbda4927a439d7f42883dd04943475fe414b95cea16dd25334831e6\
    11af0ae01de3d31f157597480e31fda971ab789a47e3caeecc2fcff944703628624bd8d9459264837919adb9c1317110\
    4c27cce420b1f7fb14e119bb5951d23e41ac6924481db71948ddf1073816f99bdd68fedef9219ca9d57af8a4d449994e\
    3249dcdbefd5a59fafb8bf000147182909e7b20d33452916a60351c6d2a9b82899c29a127c5d8615daebe384ef67ace9\
    4329bc12e873644cb42428ccccfb917763823d09b826922f4709ec78967a203753d20da38bfa45228d93757cecd529a2\
    7a60b200f4864d03d40f70c33975af6d3ba770e03e6c26d7a6fe8d6c2b5911221904b6f45c7dd687ac6b8eadba292131\
    fdc58841a76263b97976b9a6ff7a0516459b9200bd3a18bac07fd59d7adc5df1e830b259751877eac0fc4bb6064c18d9\
    e70410aa312a537799b7e1d9fcc532538600175d1eba758eca110ac7bddab5695e0c48a56ea6e02e602f9a1d090b712e\
    0af3d840811ef698cd3fafb648a4d24cf4b7166549be5c704725731624a247d69edea6026e2a294c75bbe0b3593cfabb\
    8087ba3d00585c45f83fff6feb6018b1de2e39a41ff3fc54459b846d0c720509ca032870fe1fb996a304828467749045\
    c82b29790505295d4f4e929f0f3c7ff2fb49c0aa249c462b089d8b3ea942d1d805508705cb94fd8cc183b957c9a17d8b\
    d97c081f0fa68526abde22940df16c3ab72e96364f4e870b7e085a3bb50bfbbe8f7664ee4fd6730001d2de8757fb0fb1\
    9fbde26a04b45f2df6ebfa3249976c636e3b51fd515c1004456295a257259c0f4ea51ad8f47d4783259ad39870d465c3\
    9c58af0164ac2ceea9a8e85cd8c16e67e9298c96398d0956d4859e731616b55873c5d2509510598ac04b2b9e7fd0051c\
    e446d67a908d97a382a62e65e3d4fc4d4d4325b672e15c588392a24eea01def6731ece04a9bdb957842707baf1037dd9\
    37c7cd15fc5e5250ef4243933c9f47f877c0e50004df11472bd6a2d50711e098f3a7afbe78a1bd958020c50bc2e78c8b\
    2cca141ada70f662f488017f437960a7dd649f4ff9075149b0a83a9f48b8f38a3c7c7c4595c3156f977f37da9062fbaa\
    655d6a8e332bb358748c1212037c4c98a2ae667532bc95633943a4789df2b3e4531a39a67ebe025bfe7b14155bbf6155\
    1bcdd88eb148f597d6fc5972e306dab4a4d74f2132bb2db83093be9791f20f56410093d591830d8e67d78f18380f0a96\
    0b2905692ee66df1f27e95313c3c4ebeff33c9078d97bde63a7510caf31b1705d81fdb573690516b9d63ffaa1d8f559d\
    6305c75a5bc85f4cb2786da97fb9fed79a9e6b9b7f4b6ef42955d5d13a40f983f7bee107bccaae9cb10c5e8458b5cfbc\
    42418a1c6035320ee092d73b430662643c5b733a8c9376bb507af33f5562c7b0676450f1aea83531ca53c142f4d77d88\
    e3a01c34c9bca257edb7f99c562df2f52fb50ed7e9f53f53887bc373a26260c893aa9a6a1d40764ddda8cc1f102649e3\
    f520c8dcf439794c23cd047e0c216fa250243552fb73e937555b8e00ef0fc2dde6710c7f25b55b6c4d9960bdb4dbc458\
    8b93e2c3c2540c0376abe9c6fb45ddca1b64327a03531f31573acf6d0bcd9a1a59e4a962b5af4ef29f4de5891567eacd\
    80f575f9fba578620d2ae54af0656c3213a2e0312b2a0ed02255ce196ce45bfe88329318389e770951690db2a5c2aecd\
    38d2a6ab3794c2069559efdbd7ae3892749d9f20dca60d12e3d45edfedbde106b5d9f1ec8353db5601b22eea34a9d052\
    9abf980641c51e24e996bea818a7c1a9faa3656302c275b208bc89b3296a8e76c746b81f9a9ba34d6220eddefba81681\
    1df54b8bc35bdc2b31330988d7556696be0fc786985ddb4a9f1690f5e6ab09346fdb8e095f0d0a5ef8b88e5fa8c16a7c\
    0dd2d0dc91407d998df36a83733d4968e4eb695dae309166b1f23503a420d76e8bea55b4a5376323fffb316b43cd36ad\
    c5b009bd3099ae1184550612ced253d9a2eb51c80e62b98e88e1fa5690cab676289a76e2246847339e3a1aa3b08e837d\
    53dd60305e9bd8095f923c7eb0fb72332525017263927510df9509cccb06c651660dd97957a505745240654511422508\
    2b00e0d65db826d2ba3abe2596149c909dfb086b6353c4b0b047b4f42fd29d35c73fad6e50c81e09f2a16555088d933a\
    d27c32c6ae005f734c5d37a4033fe3e14beb2b26dfcae7962a2889f1dc269876a67c52ca90d8dba008ead042739727c5\
    07ad85edab0213d46252999c0066a0f43cee7fe4e7df930c8abfca4f594c24caa6c8ee35f2e2fc0e7accceb30e35e4c4\
    52a8af92ff6672f236964f7b0c03430572c2beafd3345fcf6718e51aef30c60f4fac9f9580ced1429e3ff3f08eb4499b\
    aa86c6cd1413bf183aa8ff83af3dfe7e221422fb16c255b2c479373fcea0299242c814ea188183f83627b13c96303ae1\
    21c8dc1e1f1badfcc83ffbd5d8504fda";
const HYBRID_SIG: &str = "\
    af799ae0f54450dde3c95843d1929ce5d499d1f06f3ef798ed38f931e3598bfaad52940a7724c7d7c72e052768f60851\
    c195643fc12c94eee1cb98f3d88231648a50f522d2d0b21c6f247e883a083f7091a21f2e311d717ca2028adf9fc4386a\
    7970cb2fc57301015370f0f31da403547e528578b0f99ca4be0ea26b1630aeda7d9a509caae86edf85f2f0cecf2f9668\
    d27b080e6645cfb8220fbb8b1f59434cbf5628cb37f141f4932b93cb50407e2963f4be5f75cd572763c8586d3ae3b64a\
    86dcaeb188c989b491d273a58723db26a67fd005e68b9ba946c2463fb00922d2816c6584b00c4bea1d17321282c21f70\
    692ef4cd77ec34176007d59acb885334d90eba0572944852b45b56ff8ce5d7807de3b4b02e06721d0cfc185233832a31\
    85b468df7805f3406d738dc3a1d0fe4ef8f55a6e21d029983cd95349a471707c69cd236fe2ae054f1b5201ef987bdb36\
    24533f15ca9f01beb3f06ff717234fa67dc1bcc9a8100372f4c10a8ade55ed655f2146e150acc12436804c8593b0288e\
    a6f27f7b0180869c0faf4d364ff02ded6e4371c099fa32acd1e946edaeb3b69ba7cd5eecc0f9a9e09ad600f1237ab772\
    15d1b113c30691214c1ad5a8c751c200ef0e627adad915e8ad4c4afecc8e04c0ea4556ffbd4712814c0865f5a10ada25\
    d56cba675b8c03642781d1c0802c9afb116731b38d12bf1b0dae4de6c9434bfd1a479d22da1cade6ddc488ad217b135e\
    26d2d851db3a7dfbdcd3407bf5d252bdd5d76779a48cd0e7b4b132d522f4597948a054aea9cd301f6cf147a70ecce761\
    2e8f2f5f6f6d5b46c231a6bed05e4868cd321e76498aad55137e4da3119439f16e8e759301ed014ed23a561ccf7cdc85\
    8143bffc79ef4d187d9dae1975582a2d57d8bc105e608070cf6516aa2b63ebeaa247cf05770edf1e637f4d4727c5c3be\
    f21050749d4354b7229b67c50863346260e8182f1bfcd82245e450664ac156fa9e997cdeb37c5619a36c65d15f6a3187\
    fd222f2ae070c11b4e4f51c68f36ffb469b6effc86182fb4097e2a17da22eb3b88fa9b5da34dd35d5668199a62c06f5d\
    8852b216965a62acdfa193ad181ede34b4863e4a31259a92ae401477f9546a64f99d04a222a73cf9ec0b2268043951ee\
    b3a012ba82b2268fe7bd057d70edd2bd7ca4d363e975697902ec2590d0c701af766a7f5a6375871b176ce310f1ef59d5\
    8b2d0fec0a37aa0c8f06cb637c0fe7193f846e6eb535aafca99472f0df36e393ca49965d465673c951dd820bcb3e2c4d\
    44afbed7925fbcf0ee02f41d27470d3d1063707dfed5c69929df0ca7630c66ccbfd4321e047b43ff2486b0961906327a\
    1744ce7df4472e2d1f7d7788ee07ee14f96f28d964ebdede70228a5274145dca7c54b33a2e9a6503f3f3dcb051306536\
    6d20dadaacbca079a8f21fe040e0d9b1c0a8b0e5ce594279e3a3c871002b4e14d97e6d7bd9146131d65a05c63f35dc75\
    095c6fa333c63f4f96158af48dfa3508f3dbc4c150a9d585b745dc84a8b27ee34935c1f6e0131440498b0b7105e8bb4a\
    06aac75a9d86a40ef0eb51603258954c261eb01377e6915332e696b82f9beaf8f8a8a3d3efa186010bc59c46f287cb87\
    30caab36ace8c7f57ffc57c197eea2556a7aa5890b34351d9105445ab4e9a759c9235845281442fefa7c8d24124728d9\
    576a21f21a3d9142ca51ee0911db02a6543dee3f86ecee8ed9fc0707e521a356d858d4711fe7886a3a8367c1cdb61c85\
    05a1e40b1a55433e07e3937ed1ef9f8aea4fd491e5ef5ba84f72dd102bcfe5a2b052118e6c4979baeab0bfbafb602866\
    c5f88dcb4a347639df500a559cace97e6ab153e010b36c7fe3be15d58c86aebf171c303a0db39cc71e457879995a507e\
    8c60b535ae2332ed818d992757ec8b9095d8143e2bc5d59bc8d1d1a6f5ac502918e89f014ea16d12261bd8ad7510268e\
    aae20d7ad263ac85b7d3b3cdb7ddbc7299208260654f306492fc870e7432888367be999d7f84c5a0144c622ddb105c8c\
    843ecf0b410aec36e15561411406b6e5d6f61241fa2a8170ab89cf6bd912ef3ca34dd68809d30f8560ad35607c19c3b0\
    02fe6bb8972af4c6e941e9fe4e2d172de6c635ea69e13d40b6fc79fa91f67646c8703e5ad63cd2d1702fdb332627d081\
    0b9fe34775b212353056c61286c0b19e3d9de44a01dc46a27aace694e6e3454a526e3b8e0824f685795085e593103249\
    32be9a75ada704df118270f1f1f387e22cef4eeee10d2eeae32ac8b21b1db16ecd0013b067e629d6b6b95d6a69d3945a\
    1a989f82d70c67c86a81af82bdac290342efdb4d8205cd3414d4f565164bdeb47a5ff7582a0a443e11b53e766eb994fe\
    e547554d3edfc0aaa3b89e3727244e14385098a57a29d976949602b82b258120ed05ac2354a68d18fa634945715da4f2\
    8fcd08cb3a1b21433d61e34ed30fba0baf0ae1d4e2bfdfbaff4fd10ad63040297e412d86596e8421523f58198ad31dd5\
    6cbdf3192792777e6d05e76fc85aa581515ab769aac16577245d5f92933c73d09141230edd14aba2ec52f01c33666376\
    71bc5c851198b7cdfa1691653ba8381ee69bce6409af9f3f5f0dafd3440797b851c56a04760584607383c64090b2586d\
    8e63f7b5ada521cf0db3162917f7bab435b61120ca91191991005beca3b7f7f991294836479dad9550d069d989733ea4\
    147573bdf76e7e0ec88b61afdfae6bc3e4cfbf95bc23531c011115102f715c81900d1ba681139124617d74d340081a1d\
    c98b6faf7d6a18724bb4354f6f08e5ea92e7226aec7eeb794586b290becb82251cabac2a678f651d6bc8e45a74ebe992\
    5728fa8ee37576a2ed6d09695dac4e1f55ffc79633f9948a18a8c37e2bf57c968352be354b995ac8df7a9b61793d2d26\
    66f66a948cf0163f84094d868997292ee76396010c7895f6d8d2f159a7fa85ae533bc4dd2c8e678a2eaa380152904f84\
    c21bad457e33bcdc5d544e698ee7ab378f9948bd490a3ce87ac09762a829cc9d68068317b84651350583995806b5a328\
    296dcbcc7135a10e2c32dd2acd36db18052d604115445a3812873239b171696258ffdd481ebd16133d7c4e96412dcc5a\
    5e8269f5de6a35d2e0f3e8dbad61968fdaff23cfdd50f1a7d22c7c2ab309ea044a123330e68b7f844d5f0deab6138c12\
    773095dfa2076b100c08497ba388e87c4ba1bac654032c268821c794254c42f5df2beb7504d7576fd625929d22828cbe\
    a4d40ad26456870aa3372f072cb9ee6bc0003b224cd0a21ce9464551e4556e1ef2ececffad004069902f9fd391a73208\
    e37fb68b24f55fcb489122fe5ae17d278af46f01645e1055dff7a7be0c4fbf10627f98bb489b29688549d932b899b261\
    8354ea6bbc1a1a567748313f5fb4087a3e1beacaf43aaf354147ed362fb30327d322517c57fdd3c38f81135b9292b9e7\
    5c4967f27d7da759e78f0a492a0fbfdb8878af106d3482bfd8d08ff48e47dffa6d9f0c7e9e90763d85fc8b2185ab3adf\
    626fae69f13da5f043bc7f4ac0a0ded8e9baf68317b1197eebb580b8e0f63dfeb6a0fb227afb32dfa21939d28b0b4c96\
    9cc3a25814ea3ec25120ad19e0fa606075fb0279225d73714380f65199221216b067d019c73f7508f1bfb812c94519de\
    efafa532a727cec51582e98492a97213e7a35c997059cd977ccaa6809a982490530862eb8bafd4c4f52329c3bb32c469\
    451114b102d5fe19b30b8e7c9afadc38c62d08d9e6fd33d81186bab78ec0e005f9e6db8e5942c5bcd9105ee33c2b63a0\
    322dee7da729dec9869442d2e56273638f579d4276e406ecd82979364d8f8e08365f5d43803f5adb51e9337f3ca10d52\
    9a8c55b553af30f0b5ca07a0b5ab7c350bb637fe11896ce43eba58a3b84d96be35429dc71a0fed91cec10daf68420554\
    18aed19c0cb5cba87ba8838476925688eaae90bb819fd8d8a578bd7743ef70699cfcafb4f4eda264314b097f483119de\
    add9dd4c7800f5f515055f2f2188acd76cdd51a15d8af23a2ef96f1987024a7e1dc9f2dce291599826b2a14bcc60038e\
    b7b1a4bea062cb45b3aeaab11280ac2ff7ead27438ba1951aad0cf3995ceac5c4c2707970e90fd7b31ff8903e9035b17\
    fe9b4ba2797e0803fba6f0a7c1306b2ed6f5c79d852f086fbc48b7637753a11d32bcc8f0e3f6cbd886e1d82267218d33\
    111434d45bbd3227d3a919c324936e4fb967ebcd473f2d5d2de88b03b3407fe4111bc99fe729b7d2d6b0f3b293ca5090\
    d994976a53fc689457777ebbb4e55474245add7f6b879e5a78bc64ee6418e792c8b0a32648db7c3ad4d4a7237ed2ca94\
    2a5b8baf12666a5477cd6c81b18ac44f7d92a98ec7e1b1bcf91694d72213c17510bb32dd239cdd063fe10a85e4506dc8\
    5dc52613ea34e910f127b9a95fe03541f0fcea9480d5f6931e00734509f6b05286b49b1700b732763bde7ddbf07a44f9\
    02dc2f6f4f47a17f1d700a6d7708eef2a5b312ad5f5882b1340653d58ad05ee07a546fcdac950101436ec0de2f3f94f2\
    b744415d7d01a209ffc0d44b54b42ed63c625a083a9a26955067d8782cdb9dff40577d8ad41f31346e798aa0a8cadddf\
    1a1f23285a828dc7d4e6fe495458aefe0f1a2f3f668092a4bf104a768eb0bb000000000000000005101b20292ff6ba2c\
    fb9cc70ede2321f86c071170f4d78440f445daa176d53bb8f5b82706c2d2420d4729470df46505640a5a4032f4f6a943\
    bf7df19c7f3741816ab31d6203";
/// RFC 9881, Appendix C.1.2.1: the ML-DSA-65 private key in the seed form.
const MLDSA65_PKCS8: &str = "3034020100300b060960864801650304031204228020\
                             000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
/// RFC 7748 §6.1: Alice's private key and Bob's public key.
const X25519_ALICE: &str = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a";
const X25519_BOB: &str = "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f";
/// A PHC string `password::verify` accepts, so Argon2 runs; the password here does not match it.
const PHC: &str = "$argon2id$v=19$m=65536,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA\
                   $aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g";

/// xorshift64: a few lines, and the same numbers for the same seed everywhere.
struct Rng(u64);

impl Rng {
    /// A number below `n`, which is above 0.
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Breaks `input` one to three times: a bit flipped, a byte replaced, the end
/// cut off, a slice repeated in place, bytes appended or a byte inserted.
fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut b = input.to_vec();
    for _ in 0..=rng.below(3) {
        let at = rng.below(b.len() + 1);
        match rng.below(6) {
            0 if at < b.len() => b[at] ^= 1 << rng.below(8),
            1 if at < b.len() => b[at] = rng.below(256) as u8,
            2 => b.truncate(at),
            3 => {
                let end = at + rng.below(b.len() - at + 1);
                b.splice(end..end, b[at..end].to_vec());
            }
            4 => b.extend((0..=rng.below(4)).map(|_| rng.below(256) as u8)),
            _ => b.insert(at, rng.below(256) as u8),
        }
    }
    b
}

/// `KRYPTO_MUTATION_SEED` (a decimal `u64`) when it is set, otherwise a new seed.
fn seed() -> u64 {
    match std::env::var("KRYPTO_MUTATION_SEED") {
        Ok(s) => s
            .parse()
            .unwrap_or_else(|_| panic!("KRYPTO_MUTATION_SEED is not a decimal u64: {s:?}")),
        Err(std::env::VarError::NotPresent) => {
            u64::from_le_bytes(krypto::random_bytes(8).unwrap().try_into().unwrap())
        }
        Err(e) => panic!("KRYPTO_MUTATION_SEED: {e}"),
    }
}

/// `b` split after `n` bytes, or whole and empty when it is shorter.
fn split(b: &[u8], n: usize) -> (&[u8], &[u8]) {
    b.split_at(n.min(b.len()))
}

/// A directory of the test's own, removed when the test ends, a failed one included.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Hands one input to a function under test; the answer is not checked.
type Call<'a> = Box<dyn Fn(&[u8]) -> bool + 'a>;

/// A function under test: its name, its rounds, its valid starting inputs and its call.
struct Target<'a>(&'a str, usize, Vec<Vec<u8>>, Call<'a>);

fn target<'a>(
    name: &'a str,
    rounds: usize,
    starts: Vec<Vec<u8>>,
    call: impl Fn(&[u8]) -> bool + 'a,
) -> Target<'a> {
    Target(name, rounds, starts, Box::new(call))
}

#[test]
#[allow(deprecated)] // krypto tests the schemes on the way out while it offers them
fn no_broken_input_makes_krypto_panic() {
    let seed = seed();
    // Written past the harness's capture, so the seed is known also when a
    // call aborts the process (a stack overflow, a sanitizer report).
    let _ = writeln!(std::io::stderr(), "mutation seed {seed}");
    let unhex = |s: &str| hex::decode(s).unwrap();
    // The fixtures' master key and derived key, as in `files_made_once_still_open`.
    let mk = MasterKey::from_bytes(SecretBuf::from_vec((0u8..32).collect()).unwrap()).unwrap();
    let key = mk.derive(b"ctx/v1", b"s").unwrap();
    let new_key = mk.derive(b"ctx/v2", b"s").unwrap();
    let alice = SecretBuf::from_vec(unhex(X25519_ALICE)).unwrap();
    let pw = SecretString::from_string("mutation".to_string()).unwrap();
    let dir = TempDir(std::env::temp_dir().join(format!("krypto-mutation-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let file = dir.0.join("store");
    let store_file = |b: &[u8]| {
        std::fs::write(&file, b).expect("write the store file");
        file.as_path()
    };
    let blobs = vec![
        include_bytes!("fixtures/rust-blob-aegis256.bin").to_vec(),
        include_bytes!("fixtures/rust-blob-aes256gcm.bin").to_vec(),
        include_bytes!("fixtures/rust-blob-xchacha20.bin").to_vec(),
    ];
    let stores = vec![
        include_bytes!("fixtures/rust.store").to_vec(),
        include_bytes!("fixtures/rust-v2.store").to_vec(),
    ];
    // Text is broken as bytes; where that leaves it invalid UTF-8, each invalid
    // sequence becomes U+FFFD.
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    let b64 = vec!["c2FsdHNhbHRzYWx0c2FsdA==".into(), "a3J5cHRvISE=".into()];
    let b64_nopad = vec!["c2FsdHNhbHRzYWx0c2FsdA".into(), "a3J5cHRvISE".into()];
    // The verify inputs are key and signature end to end, split at the key's length.
    let ed25519 = vec![[unhex(ED25519_PUBLIC), unhex(ED25519_SIG)].concat()];
    let p256 = vec![[unhex(P256_PUBLIC), unhex(P256_SIG)].concat()];
    let hybrid = vec![[unhex(HYBRID_PK), unhex(HYBRID_SIG)].concat()];
    let (hybrid_context, hybrid_message) = (unhex(HYBRID_CTX), unhex(HYBRID_M));
    // A new ML-DSA-65 key pair's public key and a signature over "m".
    let (mldsa65_private, mldsa65_public) = sign::mldsa65_keypair().unwrap();
    let mldsa65_sig = sign::mldsa65_sign(&mldsa65_private, b"m").unwrap();
    let mldsa65 = vec![[mldsa65_public, mldsa65_sig].concat()];
    let mldsa65_pkcs8 = vec![unhex(MLDSA65_PKCS8)];
    let bob = vec![unhex(X25519_BOB)];
    // One valid envelope (to Alice's public key, so `alice` can open it) as the
    // mutation target's starting input.
    let alice_pub = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    let sample = SecretBuf::from_vec(b"sample".to_vec()).unwrap();
    let mut hpke_envelopes = vec![hpke::hpke_seal(&alice_pub, b"ctx", b"aad", &sample).unwrap()];
    // One X-Wing envelope too, so the variable-length parse and the ML-KEM
    // decap are fuzzed as well.
    let (_, xw_pub) = hpke::hpke_kem_keypair().unwrap();
    hpke_envelopes.push(hpke::hpke_seal(&xw_pub, b"ctx", b"aad", &sample).unwrap());
    let master_bytes = vec![(0u8..32).collect()];
    // The rounds follow what a call costs in a debug build, several seconds in all.
    // `password::verify` runs Argon2 (64 MiB or more) whenever its broken input
    // is still a PHC string it accepts, so it has few rounds.
    let targets = vec![
        target("open", 400, blobs.clone(), |b| {
            krypto::open(&key, b).is_ok()
        }),
        target("open_with_aad", 400, blobs.clone(), |b| {
            krypto::open_with_aad(&key, b, b"aad").is_ok()
        }),
        target("blob_key_id", 5000, blobs.clone(), |b| {
            krypto::blob_key_id(b).is_ok()
        }),
        target("reseal", 400, blobs, |b| {
            krypto::reseal(&key, &new_key, &[2; 16], b).is_ok()
        }),
        target("hex::decode", 5000, vec![ED25519_PUBLIC.into()], |b| {
            hex::decode(&text(b)).is_ok()
        }),
        target("base64::decode", 5000, b64, |b| {
            base64::decode(&text(b)).is_ok()
        }),
        target("base64::decode_nopad", 5000, b64_nopad, |b| {
            base64::decode_nopad(&text(b)).is_ok()
        }),
        target("password::verify", 24, vec![PHC.into()], |b| {
            password::verify(&pw, &text(b)).is_ok()
        }),
        target("sign::ed25519_verify", 400, ed25519.clone(), |b| {
            let (public, sig) = split(b, 32);
            sign::ed25519_verify(public, &[0x72], sig).is_ok()
        }),
        target("sign::ed25519_verify_relaxed", 400, ed25519, |b| {
            let (public, sig) = split(b, 32);
            sign::ed25519_verify_relaxed(public, &[0x72], sig).is_ok()
        }),
        target("sign::ecdsa_p256_verify", 400, p256, |b| {
            let (public, sig) = split(b, 65);
            sign::ecdsa_p256_verify(public, b"sample", sig).is_ok()
        }),
        target("sign::mldsa65_ed25519_verify", 100, hybrid, |b| {
            let (public, sig) = split(b, 1984);
            sign::mldsa65_ed25519_verify(public, &hybrid_context, &hybrid_message, sig).is_ok()
        }),
        target("sign::mldsa65_verify", 100, mldsa65, |b| {
            let (public, sig) = split(b, 1952);
            sign::mldsa65_verify(public, b"m", sig).is_ok()
        }),
        target("sign::mldsa65_public", 100, mldsa65_pkcs8.clone(), |b| {
            SecretBuf::from_vec(b.to_vec())
                .and_then(|key| sign::mldsa65_public(&key))
                .is_ok()
        }),
        target("sign::mldsa65_sign", 50, mldsa65_pkcs8, |b| {
            SecretBuf::from_vec(b.to_vec())
                .and_then(|key| sign::mldsa65_sign(&key, b"m"))
                .is_ok()
        }),
        target("exchange::x25519_shared", 2000, bob, |b| {
            exchange::x25519_shared(&alice, b).is_ok()
        }),
        target("hpke::hpke_open", 400, hpke_envelopes.clone(), |b| {
            hpke::hpke_open(&alice, b"ctx", b"aad", b).is_ok()
        }),
        // Names the KEM the envelope says it has, so that both KEMs are read.
        target("hpke::hpke_open_with", 100, hpke_envelopes.clone(), |b| {
            let kem = if b.get(5..7) == Some(&hpke::HPKE_KEM_XWING_ID.to_be_bytes()[..]) {
                hpke::Kem::XWing
            } else {
                hpke::Kem::X25519
            };
            hpke::hpke_open_with(kem, hpke::Aead::Aes256Gcm, &alice, b"ctx", b"aad", b).is_ok()
        }),
        target("hpke::hpke_upgrade", 100, hpke_envelopes, |b| {
            hpke::hpke_upgrade(&alice, &xw_pub, b"ctx", b"aad", b).is_ok()
        }),
        target("hpke::hpke_seal", 400, vec![xw_pub.clone()], |b| {
            hpke::hpke_seal(b, b"ctx", b"aad", &sample).is_ok()
        }),
        target("MasterKey::from_bytes", 2000, master_bytes, |b| {
            SecretBuf::from_vec(b.to_vec())
                .and_then(MasterKey::from_bytes)
                .is_ok()
        }),
        target("SecretStore::open", 400, stores.clone(), |b| {
            SecretStore::open(store_file(b), &mk).is_ok()
        }),
        // Names the version the file says it has, so that both versions are read.
        target("SecretStore::open_with_version", 400, stores.clone(), |b| {
            let version = b.get(4).copied().unwrap_or(2);
            SecretStore::open_with_version(store_file(b), &mk, version).is_ok()
        }),
        target("SecretStore::key_id_from_file", 1000, stores.clone(), |b| {
            SecretStore::key_id_from_file(store_file(b)).is_ok()
        }),
        target("SecretStore::open_with_min_counter", 400, stores, |b| {
            SecretStore::open_with_min_counter(store_file(b), &mk, 1).is_ok()
        }),
    ];
    // xorshift64 never leaves 0, so seed 0 runs as seed 1.
    let mut rng = Rng(seed.max(1));
    for Target(name, rounds, starts, call) in &targets {
        for round in 0..*rounds {
            let input = mutate(&mut rng, &starts[round % starts.len()]);
            let started = Instant::now();
            let what = match catch_unwind(AssertUnwindSafe(|| call(&input))) {
                Err(_) => "panicked".to_string(),
                Ok(_) if started.elapsed() > SLOW => format!("took {:?}", started.elapsed()),
                Ok(_) => continue,
            };
            let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
            panic!(
                "`{name}` {what} in round {round} of seed {seed}\ninput ({} bytes): {hex}\n\
                 repeat it with: KRYPTO_MUTATION_SEED={seed} cargo test --test mutation",
                input.len()
            );
        }
    }
}
