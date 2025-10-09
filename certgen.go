package main

import (
	gocrypto "crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"os"
	"time"

	atcrypto "github.com/bluesky-social/indigo/atproto/crypto"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
)

var OID_SECP256K1 asn1.ObjectIdentifier = []int{1, 3, 132, 0, 10}

// uses Go code to generate a es256p cert, then rewrites and resigns it into an es256k cert
func GenerateES256KCert(signer gocrypto.Signer) ([]byte, error) {
	keyUsage := x509.KeyUsageDigitalSignature

	notBefore := time.Now()
	notAfter := notBefore.Add((100 * 365 * 24) * time.Hour)

	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate P256 key: %w", err)
	}

	// pub := priv.Public().(*ecdsa.PublicKey)
	// publicKeyBytes := elliptic.Marshal(elliptic.P256(), pub.X, pub.Y)
	pub := signer.Public().(*ecdsa.PublicKey)
	publicKeyBytes := elliptic.Marshal(crypto.S256(), pub.X, pub.Y) //nolint:all
	atpub, err := atcrypto.ParsePublicUncompressedBytesK256(publicKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	idhash := sha1.Sum(publicKeyBytes)
	subjectKeyID := idhash[:]

	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   atpub.DIDKey(),
			Organization: []string{"Streamplace"},
		},
		NotBefore: notBefore,
		NotAfter:  notAfter,

		KeyUsage:              keyUsage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		BasicConstraintsValid: true,
		SubjectKeyId:          subjectKeyID,
		AuthorityKeyId:        subjectKeyID,
	}

	p256DERBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, priv.Public(), priv)
	if err != nil {
		return nil, fmt.Errorf("failed to create p256 certificate: %w", err)
	}

	var p256cert certificate
	if _, err := asn1.Unmarshal(p256DERBytes, &p256cert); err != nil {
		return nil, fmt.Errorf("failed to unmarshal p256 cert: %w", err)
	}

	old := p256cert.TBSCertificate

	var paramBytes []byte
	paramBytes, err = asn1.Marshal(OID_SECP256K1)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal OID_SECP256K1: %w", err)

	}
	var signingAlg pkix.AlgorithmIdentifier
	signingAlg.Algorithm = old.PublicKey.Algorithm.Algorithm
	signingAlg.Parameters.FullBytes = paramBytes

	k256info := publicKeyInfo{
		Algorithm: signingAlg,
		PublicKey: asn1.BitString{
			Bytes:     publicKeyBytes,
			BitLength: len(publicKeyBytes) * 8,
		},
	}

	tbs := tbsCertificate{
		Version:            old.Version,
		SerialNumber:       old.SerialNumber,
		SignatureAlgorithm: old.SignatureAlgorithm,
		Issuer:             old.Issuer,
		Validity:           old.Validity,
		Subject:            old.Subject,
		PublicKey:          k256info,
		UniqueID:           old.UniqueID,
		SubjectUniqueID:    old.SubjectUniqueID,
		Extensions:         old.Extensions,
	}

	toSign, err := asn1.Marshal(tbs)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal p256 cert: %w", err)
	}
	h := gocrypto.SHA256.New()
	h.Write(toSign)
	digest := h.Sum(nil)
	sig, err := signer.Sign(rand.Reader, digest, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to sign k256k cert: %w", err)
	}
	k256cert := certificate{
		TBSCertificate:     tbs,
		SignatureAlgorithm: p256cert.SignatureAlgorithm,
		SignatureValue:     asn1.BitString{Bytes: sig, BitLength: len(sig) * 8},
	}

	k256DERBytes, err := asn1.Marshal(k256cert)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal k256k cert: %w", err)
	}

	bs := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k256DERBytes})
	return bs, nil
}

func ParseES256KCert(pembs []byte) (*atcrypto.PublicKeyK256, error) {
	// todo: there may be a chain here
	block, _ := pem.Decode(pembs)

	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block containing the cert")
	}

	k256cert := certificate{}
	_, err := asn1.Unmarshal(block.Bytes, &k256cert)
	if err != nil {
		return nil, err
	}

	pub, err := atcrypto.ParsePublicUncompressedBytesK256(k256cert.TBSCertificate.PublicKey.PublicKey.Bytes)
	if err != nil {
		return nil, err
	}

	return pub, nil
}

func HexAddr(pub *ecdsa.PublicKey) string {
	addr := crypto.PubkeyToAddress(*pub)
	hex := hexutil.Encode(addr.Bytes())
	return hex
}

func HexAddrFromSigner(signer gocrypto.Signer) (string, error) {
	pub := signer.Public()
	ecpub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return "", fmt.Errorf("keypair is not an ecdsa key")
	}
	return HexAddr(ecpub), nil
}

// GetEthereumAddress extracts the Ethereum address from an atcrypto.PublicKeyK256
func GetEthereumAddress(pubKey *atcrypto.PublicKeyK256) (string, error) {
	pub, err := secp256k1.ParsePubKey(pubKey.Bytes())
	if err != nil {
		return "", fmt.Errorf("failed to parse public key: %w", err)
	}
	return HexAddr(pub.ToECDSA()), nil
}

// marshalPrivateKeyToPEM converts a private key to PEM format
func marshalPrivateKeyToPEM(priv *atcrypto.PrivateKeyK256) ([]byte, error) {
	priv2 := secp256k1.PrivKeyFromBytes(priv.Bytes())
	if priv2 == nil {
		return nil, fmt.Errorf("invalid authorization key (not valid secp256k1)")
	}
	key := priv2.ToECDSA()

	privBytes, err := asn1.Marshal(ecPrivateKey{
		Version:       1,
		PrivateKey:    key.D.FillBytes(priv.Bytes()),
		NamedCurveOID: OID_SECP256K1,
		PublicKey:     asn1.BitString{Bytes: elliptic.Marshal(key.Curve, key.X, key.Y)},
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes}), nil
}

// unmarshalPrivateKeyFromPEM converts PEM format back to atcrypto.PrivateKeyK256
func unmarshalPrivateKeyFromPEM(keyBs []byte) (*atcrypto.PrivateKeyK256, error) {
	block, _ := pem.Decode(keyBs)
	if block == nil {
		return nil, fmt.Errorf("failed to parse PEM block containing the key")
	}
	if block.Type != "EC PRIVATE KEY" {
		return nil, fmt.Errorf("key is not an EC PRIVATE KEY")
	}

	ecPriv := ecPrivateKey{}
	_, err := asn1.Unmarshal(block.Bytes, &ecPriv)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal private key: %w", err)
	}

	priv, err := atcrypto.ParsePrivateBytesK256(ecPriv.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to parse private key: %w", err)
	}

	return priv, nil
}

// generateAndSavePrivateKey creates a new private key and saves it to the specified file
func generateAndSavePrivateKey(keyPath string) (*atcrypto.PrivateKeyK256, error) {
	priv, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	keyBs, err := marshalPrivateKeyToPEM(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}

	err = os.WriteFile(keyPath, keyBs, 0600)
	if err != nil {
		return nil, fmt.Errorf("failed to write private key to file: %w", err)
	}

	return priv, nil
}

// loadPrivateKey loads a private key from the specified file
func loadPrivateKey(keyPath string) (*atcrypto.PrivateKeyK256, error) {
	keyBs, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read key: %w", err)
	}

	return unmarshalPrivateKeyFromPEM(keyBs)
}

type certificate struct {
	TBSCertificate     tbsCertificate
	SignatureAlgorithm pkix.AlgorithmIdentifier
	SignatureValue     asn1.BitString
}

type tbsCertificate struct {
	Raw                asn1.RawContent
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       *big.Int
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           validity
	Subject            asn1.RawValue
	PublicKey          publicKeyInfo
	UniqueID           asn1.BitString   `asn1:"optional,tag:1"`
	SubjectUniqueID    asn1.BitString   `asn1:"optional,tag:2"`
	Extensions         []pkix.Extension `asn1:"omitempty,optional,explicit,tag:3"`
}

type validity struct {
	NotBefore, NotAfter time.Time
}

type publicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type ecPrivateKey struct {
	Version       int
	PrivateKey    []byte
	NamedCurveOID asn1.ObjectIdentifier `asn1:"optional,explicit,tag:0"`
	PublicKey     asn1.BitString        `asn1:"optional,explicit,tag:1"`
}

func Validate() error {
	bs, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to read stdin: %v\n", err)
		return fmt.Errorf("failed to read stdin: %v", err)
	}
	pubkey, err := ParseES256KCert(bs)
	if err != nil {
		return fmt.Errorf("failed to parse cert: %v", err)
	}
	fmt.Printf("Public Key: %s\n", pubkey.DIDKey())

	ethAddr, err := GetEthereumAddress(pubkey)
	if err != nil {
		return fmt.Errorf("failed to get ethereum address: %v", err)
	}
	fmt.Printf("Ethereum Address: %s\n", ethAddr)
	return nil
}

func Run() error {
	keyFlag := flag.String("key", "es256k_private.pem", "private key (will be created if not provided)")
	certFlag := flag.String("cert", "es256k_cert.pem", "cert file to create")
	validateFlag := flag.Bool("validate", false, "take a cert from stdin and display the public key and ethereum address")
	flag.Parse()

	if *validateFlag {
		err := Validate()
		if err != nil {
			return fmt.Errorf("failed to validate: %v", err)
		}
		return nil
	}

	// Load or generate private key
	var priv *atcrypto.PrivateKeyK256
	var err error

	_, err = os.Stat(*keyFlag)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("failed to stat key: %v", err)
		}
		// Generate new private key
		priv, err = generateAndSavePrivateKey(*keyFlag)
		if err != nil {
			return err
		}
		fmt.Printf("Generated new private key and saved to %s\n", *keyFlag)
	} else {
		// Load existing private key
		priv, err = loadPrivateKey(*keyFlag)
		if err != nil {
			return err
		}
	}

	// Convert to signer for certificate generation
	key := secp256k1.PrivKeyFromBytes(priv.Bytes())
	if key == nil {
		return fmt.Errorf("invalid authorization key (not valid secp256k1)")
	}
	var signer gocrypto.Signer = key.ToECDSA()

	// Generate certificate
	cert, err := GenerateES256KCert(signer)
	if err != nil {
		return fmt.Errorf("failed to generate cert: %v", err)
	}

	// Write certificate to file
	err = os.WriteFile(*certFlag, cert, 0600)
	if err != nil {
		return fmt.Errorf("failed to write cert to file: %v", err)
	}
	fmt.Printf("Wrote cert to %s\n", *certFlag)

	// Display information
	ethAddr, err := HexAddrFromSigner(signer)
	if err != nil {
		return fmt.Errorf("failed to get eth address: %v", err)
	}
	fmt.Printf("Eth Address: %s\n", ethAddr)

	pub, err := priv.PublicKey()
	if err != nil {
		return fmt.Errorf("failed to get public key: %v", err)
	}
	fmt.Printf("DID: %s\n", pub.DIDKey())

	return nil
}

func main() {
	err := Run()
	if err != nil {
		log.Fatalf("failed to run: %v", err)
	}
}
