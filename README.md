# certgen

Using it:
```
go run certgen.go
```

That will give you es256k_cert.pem and es256k_private.pem. Then you need secp256k1-enabled c2patool:

```
cargo install c2patool --git https://github.com/streamplace/c2pa-rs --rev 544825abfaf9e588813e18dba70c8d5afd039d46
```

Finally, you can use `c2patool` to embed metadata into the file using the manifest in manifest.example.json:

```
c2patool /path/to/input-file.mp4 --manifest manifest.example.json --output signed.mp4
```

To determine the signer of a key you can use c2patool to output the cert from the file in PEM format, then use the `--validate` to determine the key:

```
c2patool --certs signed.mp4 | go run certgen.go --validate

Public Key: did:key:zQ3shn5Lpzrc5BuNgwCFrrrmbNbVuPfR2jnCTo84Pvki3b1uk
Ethereum Address: 0xeaa6f7bf94f3c0ed27702229fcd15b3088278e54
```
