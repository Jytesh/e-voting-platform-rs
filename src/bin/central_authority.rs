use clap::{Parser, Subcommand};
use serde_json;
use vote_crypto::aes_crypto;
use vote_crypto::crypto::{self, PQCKeyPairStorable};

use std::fs;

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    CreateKeys,
    Encrypt {
        input_file: String,
        encrypted_file: String,
    },
    Decrypt {
        encrypted_file: String,
        decrypted_file: String,
    },
}

fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::CreateKeys) => {
            println!("Creating keys...");
            let key_pair = crypto::PQCKeyPairStorable::new("central_authority".to_string());

            let json_data =
                serde_json::to_string_pretty(&key_pair).expect("Failed to serialize keys to JSON");

            fs::write("central_authority_keys.json", json_data).expect("Unable to write file");
            println!("Keys created and saved to central_authority_keys.json");
            // For example: create_keys();
        }
        Some(Commands::Encrypt {
            input_file,
            encrypted_file,
        }) => {
            println!(
                "Encrypting data from {} and saving to {}",
                input_file, encrypted_file
            );
            let key_file = "central_authority_keys.json";
            let key_data = fs::read_to_string(key_file).expect("Unable to read key file");
            let key_pair: crypto::PQCKeyPair =
                serde_json::from_str::<PQCKeyPairStorable>(&key_data)
                    .unwrap()
                    .get_pair();
            let input = fs::read_to_string(input_file).expect("Unable to read input file");
            let _file: fs::File =
                fs::File::create(&encrypted_file).expect("Unable to create encrypted file");
            let (cipher_text_enc, shared_secret) = key_pair.encapsulate();

            let (nonce, cipher_text) =
                aes_crypto::encrypt_message(input.as_bytes(), &shared_secret);
            let mut output = vec![];

            // encrypted data is like cipher_text_enc[0..1088] + nonce[1088..1100] + cipher_text[1100..]

            output.extend_from_slice(&cipher_text_enc);
            output.extend_from_slice(&nonce);
            output.extend_from_slice(&cipher_text);

            println!("Nonce: {:?}", nonce);
            println!("Cipher Text Length: {}", cipher_text.len());
            println!("Shared : {:?}", shared_secret);

            fs::write(&encrypted_file, output).expect("Unable to write encrypted file");
            println!("Data encrypted and saved to {}", encrypted_file);
        }
        Some(Commands::Decrypt {
            encrypted_file,
            decrypted_file,
        }) => {
            println!(
                "Decrypting data from {} and saving to {}",
                encrypted_file, decrypted_file
            );
            let key_file = "central_authority_keys.json";
            let key_data = fs::read_to_string(key_file).expect("Unable to read key file");
            let key_pair: crypto::PQCKeyPair =
                serde_json::from_str::<PQCKeyPairStorable>(&key_data)
                    .unwrap()
                    .get_pair();

            let encrypted_data = fs::read(encrypted_file).expect("Unable to read encrypted file");
            if encrypted_data.len() < 12 {
                panic!("Encrypted file is too short to contain a valid nonce.");
            }
            if encrypted_data.len() < 1100 {
                panic!("Encrypted file is too short to contain valid ciphertext and nonce.");
            }
            // encrypted data is like cipher_text_enc[0..1088] + nonce[1088..1100] + cipher_text[1100..]
            let cipher_text_enc: aes_crypto::CipherText = encrypted_data[0..1088]
                .try_into()
                .expect("Invalid ciphertext length");

            let nonce: aes_crypto::Nonce =
                *aes_crypto::Nonce::from_slice(&encrypted_data[1088..1100]);
            let cipher_text = &encrypted_data[1100..];

            let shared_secret = key_pair.decapsulate(&cipher_text_enc);
            // print the nonce
            println!("Nonce: {:?}", nonce);
            println!("Cipher Text Length: {}", cipher_text.len());
            println!("Shared : {:?}", shared_secret);

            let decrypted_data = aes_crypto::decrypt_message(cipher_text, nonce, &shared_secret);
            fs::write(&decrypted_file, decrypted_data).expect("Unable to write decrypted file");
            println!("Data decrypted and saved to {}", &decrypted_file);
            // Here you would implement the decryption logic
            // For example: decrypt_data(encrypted_file, decrypted_file);
        }
        None => {
            println!("No command provided. Use --help for more information.");
        }
    }
}
