# Commands

- cargo run --bin central_authority create-keys

Create the keys and store in `central_authority_keys.json`, this will be used by default by all the commands

- cargo run --bin central_authority encrypt hello.txt encrypted.txt 

Encrypt the text in hello.txt and store the encrypted text in encrypt.txt, this uses the keys by default

- cargo run --bin central_authority decrypt encrypted.txt decrypted.txt

Decrypt the text from encrypt.txt and store in decrypted.txt
