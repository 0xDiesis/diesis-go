package diesis

import (
	"crypto/rand"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/ethereum/go-ethereum/common"
)

// MlDsaSigner is a pluggable NIST FIPS 204 signer compatible with local keys,
// hardware security modules, and remote enclaves.
type MlDsaSigner interface {
	Level() uint8
	PublicKey() []byte
	Address() common.Address
	SignDigest(digest common.Hash) ([]byte, error)
}

// LocalMlDsaSigner holds an in-memory FIPS 204 ML-DSA private key backed by
// Cloudflare CIRCL (pure Go, zero CGO).
type LocalMlDsaSigner struct {
	level     uint8
	publicKey []byte
	address   common.Address
	sk44      *mldsa44.PrivateKey
	sk65      *mldsa65.PrivateKey
	sk87      *mldsa87.PrivateKey
}

// Level returns the ML-DSA security level (44, 65, or 87).
func (s *LocalMlDsaSigner) Level() uint8 { return s.level }

// PublicKey returns a copy of the raw FIPS 204 public key bytes.
func (s *LocalMlDsaSigner) PublicKey() []byte {
	out := make([]byte, len(s.publicKey))
	copy(out, s.publicKey)
	return out
}

// Address returns the canonical Diesis address derived from the public key.
func (s *LocalMlDsaSigner) Address() common.Address { return s.address }

// PrivateKeyBytes returns the packed raw FIPS 204 private key bytes.
func (s *LocalMlDsaSigner) PrivateKeyBytes() []byte {
	switch s.level {
	case MlDsaLevel44:
		var buf [mldsa44.PrivateKeySize]byte
		s.sk44.Pack(&buf)
		return buf[:]
	case MlDsaLevel65:
		var buf [mldsa65.PrivateKeySize]byte
		s.sk65.Pack(&buf)
		return buf[:]
	case MlDsaLevel87:
		var buf [mldsa87.PrivateKeySize]byte
		s.sk87.Pack(&buf)
		return buf[:]
	default:
		return nil
	}
}

// GenerateMlDsaSigner generates a FIPS 204 ML-DSA keypair for level (44, 65, or 87).
// If seed is nil, cryptographic OS randomness is used; otherwise derivation is deterministic.
func GenerateMlDsaSigner(level uint8, seed *[32]byte) (*LocalMlDsaSigner, error) {
	var s [32]byte
	if seed != nil {
		s = *seed
	} else if _, err := rand.Read(s[:]); err != nil {
		return nil, fmt.Errorf("read ML-DSA keygen entropy: %w", err)
	}

	switch level {
	case MlDsaLevel44:
		pk, sk := mldsa44.NewKeyFromSeed(&s)
		var pkBuf [mldsa44.PublicKeySize]byte
		pk.Pack(&pkBuf)
		addr, err := DeriveMlDsaAddress(level, pkBuf[:])
		if err != nil {
			return nil, err
		}
		return &LocalMlDsaSigner{level: level, publicKey: pkBuf[:], address: addr, sk44: sk}, nil
	case MlDsaLevel65:
		pk, sk := mldsa65.NewKeyFromSeed(&s)
		var pkBuf [mldsa65.PublicKeySize]byte
		pk.Pack(&pkBuf)
		addr, err := DeriveMlDsaAddress(level, pkBuf[:])
		if err != nil {
			return nil, err
		}
		return &LocalMlDsaSigner{level: level, publicKey: pkBuf[:], address: addr, sk65: sk}, nil
	case MlDsaLevel87:
		pk, sk := mldsa87.NewKeyFromSeed(&s)
		var pkBuf [mldsa87.PublicKeySize]byte
		pk.Pack(&pkBuf)
		addr, err := DeriveMlDsaAddress(level, pkBuf[:])
		if err != nil {
			return nil, err
		}
		return &LocalMlDsaSigner{level: level, publicKey: pkBuf[:], address: addr, sk87: sk}, nil
	default:
		return nil, fmt.Errorf("unsupported ML-DSA security level %d (expected 44, 65, or 87)", level)
	}
}

// NewLocalMlDsaSigner constructs a LocalMlDsaSigner from raw packed FIPS 204 private key bytes.
func NewLocalMlDsaSigner(level uint8, privateKey []byte) (*LocalMlDsaSigner, error) {
	switch level {
	case MlDsaLevel44:
		if len(privateKey) != mldsa44.PrivateKeySize {
			return nil, fmt.Errorf("invalid ML-DSA-44 private key length: expected %d, got %d", mldsa44.PrivateKeySize, len(privateKey))
		}
		var sk mldsa44.PrivateKey
		var buf [mldsa44.PrivateKeySize]byte
		copy(buf[:], privateKey)
		sk.Unpack(&buf)
		pk := sk.Public().(*mldsa44.PublicKey)
		var pkBuf [mldsa44.PublicKeySize]byte
		pk.Pack(&pkBuf)
		addr, err := DeriveMlDsaAddress(level, pkBuf[:])
		if err != nil {
			return nil, err
		}
		return &LocalMlDsaSigner{level: level, publicKey: pkBuf[:], address: addr, sk44: &sk}, nil
	case MlDsaLevel65:
		if len(privateKey) != mldsa65.PrivateKeySize {
			return nil, fmt.Errorf("invalid ML-DSA-65 private key length: expected %d, got %d", mldsa65.PrivateKeySize, len(privateKey))
		}
		var sk mldsa65.PrivateKey
		var buf [mldsa65.PrivateKeySize]byte
		copy(buf[:], privateKey)
		sk.Unpack(&buf)
		pk := sk.Public().(*mldsa65.PublicKey)
		var pkBuf [mldsa65.PublicKeySize]byte
		pk.Pack(&pkBuf)
		addr, err := DeriveMlDsaAddress(level, pkBuf[:])
		if err != nil {
			return nil, err
		}
		return &LocalMlDsaSigner{level: level, publicKey: pkBuf[:], address: addr, sk65: &sk}, nil
	case MlDsaLevel87:
		if len(privateKey) != mldsa87.PrivateKeySize {
			return nil, fmt.Errorf("invalid ML-DSA-87 private key length: expected %d, got %d", mldsa87.PrivateKeySize, len(privateKey))
		}
		var sk mldsa87.PrivateKey
		var buf [mldsa87.PrivateKeySize]byte
		copy(buf[:], privateKey)
		sk.Unpack(&buf)
		pk := sk.Public().(*mldsa87.PublicKey)
		var pkBuf [mldsa87.PublicKeySize]byte
		pk.Pack(&pkBuf)
		addr, err := DeriveMlDsaAddress(level, pkBuf[:])
		if err != nil {
			return nil, err
		}
		return &LocalMlDsaSigner{level: level, publicKey: pkBuf[:], address: addr, sk87: &sk}, nil
	default:
		return nil, fmt.Errorf("unsupported ML-DSA security level %d (expected 44, 65, or 87)", level)
	}
}

// SignDigest signs a 32-byte digest under the empty FIPS 204 context string.
func (s *LocalMlDsaSigner) SignDigest(digest common.Hash) ([]byte, error) {
	switch s.level {
	case MlDsaLevel44:
		var sig [mldsa44.SignatureSize]byte
		if err := mldsa44.SignTo(s.sk44, digest.Bytes(), nil, true, sig[:]); err != nil {
			return nil, err
		}
		return sig[:], nil
	case MlDsaLevel65:
		var sig [mldsa65.SignatureSize]byte
		if err := mldsa65.SignTo(s.sk65, digest.Bytes(), nil, true, sig[:]); err != nil {
			return nil, err
		}
		return sig[:], nil
	case MlDsaLevel87:
		var sig [mldsa87.SignatureSize]byte
		if err := mldsa87.SignTo(s.sk87, digest.Bytes(), nil, true, sig[:]); err != nil {
			return nil, err
		}
		return sig[:], nil
	default:
		return nil, fmt.Errorf("unsupported ML-DSA security level %d", s.level)
	}
}

// VerifyMlDsaSignature verifies a FIPS 204 ML-DSA signature over digest under the empty context.
func VerifyMlDsaSignature(level uint8, publicKey []byte, digest common.Hash, signature []byte) (bool, error) {
	pkLen, sigLen, err := MlDsaKeySizes(level)
	if err != nil {
		return false, err
	}
	if len(publicKey) != pkLen {
		return false, fmt.Errorf("invalid ML-DSA-%d public key length: expected %d, got %d", level, pkLen, len(publicKey))
	}
	if len(signature) != sigLen {
		return false, fmt.Errorf("invalid ML-DSA-%d signature length: expected %d, got %d", level, sigLen, len(signature))
	}
	switch level {
	case MlDsaLevel44:
		var pk mldsa44.PublicKey
		var buf [mldsa44.PublicKeySize]byte
		copy(buf[:], publicKey)
		pk.Unpack(&buf)
		return mldsa44.Verify(&pk, digest.Bytes(), nil, signature), nil
	case MlDsaLevel65:
		var pk mldsa65.PublicKey
		var buf [mldsa65.PublicKeySize]byte
		copy(buf[:], publicKey)
		pk.Unpack(&buf)
		return mldsa65.Verify(&pk, digest.Bytes(), nil, signature), nil
	case MlDsaLevel87:
		var pk mldsa87.PublicKey
		var buf [mldsa87.PublicKeySize]byte
		copy(buf[:], publicKey)
		pk.Unpack(&buf)
		return mldsa87.Verify(&pk, digest.Bytes(), nil, signature), nil
	default:
		return false, fmt.Errorf("unsupported ML-DSA security level %d", level)
	}
}

// SignTxMlDsa populates Sender, MlDsaLevel, optional inline Pubkey, and MlDsaSignature
// on tx using signer, returning the EIP-2718 serialized envelope and signing digest.
func SignTxMlDsa(tx *TxMlDsa, signer MlDsaSigner, includePubkey bool) (serialized []byte, signingHash common.Hash, err error) {
	if tx == nil || signer == nil {
		return nil, common.Hash{}, fmt.Errorf("tx and signer must be non-nil")
	}
	tx.Sender = signer.Address()
	tx.MlDsaLevel = signer.Level()
	if includePubkey {
		tx.Pubkey = signer.PublicKey()
	} else {
		tx.Pubkey = nil
	}
	signingHash, err = tx.SigningHash()
	if err != nil {
		return nil, common.Hash{}, err
	}
	sig, err := signer.SignDigest(signingHash)
	if err != nil {
		return nil, common.Hash{}, err
	}
	tx.MlDsaSignature = sig
	serialized, err = tx.EncodeSigned()
	if err != nil {
		return nil, common.Hash{}, err
	}
	return serialized, signingHash, nil
}

// SignHybridKeyBind computes and signs the Proof-of-Possession digest for bindHybridKey (0x07),
// returning the digest, signature, and ready-to-submit calldata for precompile 0x...0300.
func SignHybridKeyBind(chainID uint64, caller common.Address, signer MlDsaSigner) (digest common.Hash, signature, calldata []byte, err error) {
	if signer == nil {
		return common.Hash{}, nil, nil, fmt.Errorf("signer must be non-nil")
	}
	digest = HybridKeyBindDigest(chainID, caller)
	signature, err = signer.SignDigest(digest)
	if err != nil {
		return common.Hash{}, nil, nil, err
	}
	calldata, err = EncodeMlDsaBindHybridKeyCalldata(signer.Level(), signer.PublicKey(), signature)
	if err != nil {
		return common.Hash{}, nil, nil, err
	}
	return digest, signature, calldata, nil
}

// SignHybridKeyRotation computes and co-signs the rotation digest for rotateHybridKey (0x09)
// with both the currently bound signer (approval) and replacement signer (newSignature).
func SignHybridKeyRotation(
	chainID uint64,
	caller common.Address,
	rotations uint64,
	currentSigner, newSigner MlDsaSigner,
) (digest common.Hash, newSignature, approval, calldata []byte, err error) {
	if currentSigner == nil || newSigner == nil {
		return common.Hash{}, nil, nil, nil, fmt.Errorf("currentSigner and newSigner must be non-nil")
	}
	rot := HybridKeyRotation{
		ChainID:          chainID,
		Caller:           caller,
		Rotations:        rotations,
		CurrentPublicKey: currentSigner.PublicKey(),
		NewLevel:         newSigner.Level(),
		NewPublicKey:     newSigner.PublicKey(),
	}
	digest, err = rot.Digest()
	if err != nil {
		return common.Hash{}, nil, nil, nil, err
	}
	approval, err = currentSigner.SignDigest(digest)
	if err != nil {
		return common.Hash{}, nil, nil, nil, err
	}
	newSignature, err = newSigner.SignDigest(digest)
	if err != nil {
		return common.Hash{}, nil, nil, nil, err
	}
	calldata, err = EncodeMlDsaRotateHybridKeyCalldata(
		newSigner.Level(),
		newSigner.PublicKey(),
		newSignature,
		currentSigner.Level(),
		approval,
	)
	if err != nil {
		return common.Hash{}, nil, nil, nil, err
	}
	return digest, newSignature, approval, calldata, nil
}
