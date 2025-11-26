use clap::{Parser, Subcommand};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use x25519_dalek::{StaticSecret, PublicKey};
use fips203::ml_kem_768; // ML-KEM-768 标准实现
use fips203::traits::{KeyGen, SerDes}; // 引入密钥生成和序列化特征

/// 命令行参数结构定义
#[derive(Parser)]
#[command(name = "MScriptKeypairRust")]
#[command(about = "A keypair generator compatible with mihomo/xray", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate subcommand wrapper
    Generate {
        #[command(subcommand)]
        mode: GenerateMode,
    },
}

#[derive(Subcommand)]
enum GenerateMode {
    /// Generate Reality keypair (X25519)
    #[command(name = "reality-keypair")]
    RealityKeypair,

    /// Generate VLESS X25519 keypair with BLAKE3 hash
    #[command(name = "vless-x25519")]
    VlessX25519 {
        /// Optional: Restore from private key string
        #[arg(index = 1)]
        private_key: Option<String>,
    },

    /// Generate VLESS ML-KEM-768 keypair
    #[command(name = "vless-mlkem768")]
    VlessMlkem768 {
        /// Optional: Restore from seed string (base64-encoded 32 bytes)
        #[arg(index = 1)]
        seed: Option<String>,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Commands::Generate { mode } => match mode {
            GenerateMode::RealityKeypair => {
                let (private_bytes, public_bytes) = generate_x25519_keypair(None);
                
                println!("PrivateKey: {}", URL_SAFE_NO_PAD.encode(private_bytes));
                println!("PublicKey:  {}", URL_SAFE_NO_PAD.encode(public_bytes));
            }
            GenerateMode::VlessX25519 { private_key } => {
                // 如果用户提供了 key，先解码
                let input_bytes = if let Some(pk_str) = private_key {
                     let decoded = URL_SAFE_NO_PAD.decode(pk_str).expect("Invalid base64 private key");
                     if decoded.len() != 32 {
                         panic!("Invalid length of X25519 private key");
                     }
                     let mut arr = [0u8; 32];
                     arr.copy_from_slice(&decoded);
                     Some(arr)
                } else {
                    None
                };

                let (private_bytes, public_bytes) = generate_x25519_keypair(input_bytes);
                let hash32 = blake3::hash(&public_bytes);

                println!("PrivateKey: {}", URL_SAFE_NO_PAD.encode(private_bytes));
                println!("Password:   {}", URL_SAFE_NO_PAD.encode(public_bytes)); // VLESS context calls public key "Password"
                println!("Hash32:     {}", URL_SAFE_NO_PAD.encode(hash32.as_bytes()));
            }
            GenerateMode::VlessMlkem768 { seed } => {
                // 生成或解码 seed (32 字节)
                let seed_bytes = if let Some(seed_str) = seed {
                    let decoded = URL_SAFE_NO_PAD.decode(seed_str).expect("Invalid base64 seed");
                    if decoded.len() != 32 {
                        panic!("Seed must be exactly 32 bytes");
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&decoded);
                    arr
                } else {
                    // 生成随机 seed
                    let mut rng = rand::thread_rng();
                    let mut seed = [0u8; 32];
                    rng.fill_bytes(&mut seed);
                    seed
                };

                // 使用 seed 生成 ML-KEM-768 密钥对
                // 注意：fips203 库的 try_keygen_with_rng 需要一个 RNG
                // 我们可以使用 ChaCha20Rng 从 seed 创建确定性 RNG
                use rand::SeedableRng;
                use rand_chacha::ChaCha20Rng;
                
                let mut rng = ChaCha20Rng::from_seed(seed_bytes);
                let (pk, sk) = ml_kem_768::KG::try_keygen_with_rng(&mut rng)
                    .expect("Keygen failed");

                // 获取字节形式
                let pk_bytes = pk.into_bytes(); // Encapsulation Key (Client)
                let _sk_bytes = sk.into_bytes(); // Decapsulation Key

                // 计算 Client (Public Key) 的 Hash32
                let hash32 = blake3::hash(&pk_bytes);

                println!("Seed:       {}", URL_SAFE_NO_PAD.encode(seed_bytes));
                println!("Client:     {}", URL_SAFE_NO_PAD.encode(pk_bytes));
                println!("Hash32:     {}", URL_SAFE_NO_PAD.encode(hash32.as_bytes()));
            }
        },
    }
}

/// 核心函数：生成 X25519 密钥对，包含特定的字节 Clamping 逻辑
fn generate_x25519_keypair(input_bytes: Option<[u8; 32]>) -> ([u8; 32], [u8; 32]) {
    let mut private_bytes = match input_bytes {
        Some(b) => b,
        None => {
            let mut rng = rand::thread_rng();
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            b
        }
    };

    // 关键步骤：实现 Go 代码中的 Clamping (Curve25519 标准)
    // privateKey[0] &= 248
    // privateKey[31] &= 127
    // privateKey[31] |= 64
    private_bytes[0] &= 248;
    private_bytes[31] &= 127;
    private_bytes[31] |= 64;

    // 使用 clamped bytes 生成公钥
    let secret = StaticSecret::from(private_bytes);
    let public = PublicKey::from(&secret);

    (private_bytes, *public.as_bytes())
}