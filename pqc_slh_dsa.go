package diesis

import (
	"fmt"

	"github.com/ethereum/go-ethereum/common"
)

// SLH-DSA (NIST FIPS 205) stateless hash-based signature verification precompile constants.
const (
	// 1-byte selector prefixes for the stateless SLH-DSA precompile (0x...0301).
	SlhDsaSelVerifySha2_128s  byte = 0x01
	SlhDsaSelVerifySha2_128f  byte = 0x02
	SlhDsaSelVerifyShake128s  byte = 0x03
	SlhDsaSelVerifyShake128f  byte = 0x04
	SlhDsaSelVerifySha2_192s  byte = 0x05
	SlhDsaSelVerifyShake192s  byte = 0x06
	SlhDsaSelVerifySha2_256s  byte = 0x07
	SlhDsaSelVerifyShake256s  byte = 0x08

	// Fixed verification gas schedule for precompile 0x...0301.
	SlhDsaGasVerifySha2_128s uint64 = 55_000
	SlhDsaGasVerifySha2_128f uint64 = 110_000
	SlhDsaGasVerifyShake128s uint64 = 75_000
	SlhDsaGasVerifyShake128f uint64 = 150_000
	SlhDsaGasVerifySha2_192s uint64 = 85_000
	SlhDsaGasVerifyShake192s uint64 = 115_000
	SlhDsaGasVerifySha2_256s uint64 = 125_000
	SlhDsaGasVerifyShake256s uint64 = 170_000
)

// SlhDsaPrecompileAddress is the canonical address of the stateless SLH-DSA (FIPS 205) precompile.
var SlhDsaPrecompileAddress = common.HexToAddress("0x0000000000000000000000000000000000000301")

// SlhDsaKeySizes returns the exact FIPS 205 public key and signature byte lengths
// for an SLH-DSA precompile selector (0x01..0x08).
func SlhDsaKeySizes(selector byte) (pubkeyLen int, sigLen int, err error) {
	switch selector {
	case SlhDsaSelVerifySha2_128s, SlhDsaSelVerifyShake128s:
		return 32, 7_856, nil
	case SlhDsaSelVerifySha2_128f, SlhDsaSelVerifyShake128f:
		return 32, 17_088, nil
	case SlhDsaSelVerifySha2_192s, SlhDsaSelVerifyShake192s:
		return 48, 16_224, nil
	case SlhDsaSelVerifySha2_256s, SlhDsaSelVerifyShake256s:
		return 64, 29_792, nil
	default:
		return 0, 0, fmt.Errorf("unsupported SLH-DSA selector 0x%02x (expected 0x01..0x08)", selector)
	}
}

// SlhDsaVerifyGas returns the precompile verification gas cost for selector (0x01..0x08).
func SlhDsaVerifyGas(selector byte) (uint64, error) {
	switch selector {
	case SlhDsaSelVerifySha2_128s:
		return SlhDsaGasVerifySha2_128s, nil
	case SlhDsaSelVerifySha2_128f:
		return SlhDsaGasVerifySha2_128f, nil
	case SlhDsaSelVerifyShake128s:
		return SlhDsaGasVerifyShake128s, nil
	case SlhDsaSelVerifyShake128f:
		return SlhDsaGasVerifyShake128f, nil
	case SlhDsaSelVerifySha2_192s:
		return SlhDsaGasVerifySha2_192s, nil
	case SlhDsaSelVerifyShake192s:
		return SlhDsaGasVerifyShake192s, nil
	case SlhDsaSelVerifySha2_256s:
		return SlhDsaGasVerifySha2_256s, nil
	case SlhDsaSelVerifyShake256s:
		return SlhDsaGasVerifyShake256s, nil
	default:
		return 0, fmt.Errorf("unsupported SLH-DSA selector 0x%02x (expected 0x01..0x08)", selector)
	}
}

// EncodeSlhDsaVerifyCalldata encodes raw calldata for precompile 0x...0301:
// selector[1] || messageHash[32] || signature[sigLen] || publicKey[pkLen].
func EncodeSlhDsaVerifyCalldata(selector byte, messageHash common.Hash, signature, publicKey []byte) ([]byte, error) {
	pkLen, sigLen, err := SlhDsaKeySizes(selector)
	if err != nil {
		return nil, err
	}
	if len(signature) != sigLen {
		return nil, fmt.Errorf("invalid SLH-DSA (0x%02x) signature length: expected %d, got %d", selector, sigLen, len(signature))
	}
	if len(publicKey) != pkLen {
		return nil, fmt.Errorf("invalid SLH-DSA (0x%02x) public key length: expected %d, got %d", selector, pkLen, len(publicKey))
	}
	out := make([]byte, 0, 1+common.HashLength+sigLen+pkLen)
	out = append(out, selector)
	out = append(out, messageHash.Bytes()...)
	out = append(out, signature...)
	out = append(out, publicKey...)
	return out, nil
}

// DecodeSlhDsaVerifyResult strictly decodes the 32-byte ABI uint256 boolean (0 or 1)
// returned by the stateless SLH-DSA verification precompile (0x...0301).
func DecodeSlhDsaVerifyResult(data []byte) (bool, error) {
	return DecodeMlDsaBoolResult(data)
}
