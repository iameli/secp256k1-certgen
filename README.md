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
