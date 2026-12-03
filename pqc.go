package diesis

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rlp"
)

// ML-DSA (NIST FIPS 204) post-quantum transaction and precompile constants.
const (
	// MlDsaTxTypeID is the EIP-2718 transaction type identifier for ML-DSA transactions.
	MlDsaTxTypeID byte = 0x70

	// Supported NIST FIPS 204 ML-DSA security levels.
	MlDsaLevel44 uint8 = 44
	MlDsaLevel65 uint8 = 65
	MlDsaLevel87 uint8 = 87

	// Canonical FIPS 204 public key lengths in bytes.
	MlDsa44PubkeyLen = 1312
	MlDsa65PubkeyLen = 1952
	MlDsa87PubkeyLen = 2592

	// Canonical FIPS 204 signature lengths in bytes.
	MlDsa44SignatureLen = 2420
	MlDsa65SignatureLen = 3309
	MlDsa87SignatureLen = 4627

	// 1-byte selector prefixes for the stateful ML-DSA precompile (0x...0300).
	MlDsaSelVerify44              byte = 0x01
	MlDsaSelVerify65              byte = 0x02
	MlDsaSelVerify87              byte = 0x03
	MlDsaSelRegisterKey           byte = 0x04
	MlDsaSelGetKey                byte = 0x05
	MlDsaSelHasKey                byte = 0x06
	MlDsaSelBindHybridKey         byte = 0x07
	MlDsaSelGetHybridKey          byte = 0x08
	MlDsaSelRotateHybridKey       byte = 0x09
	MlDsaSelGetHybridKeyRotations byte = 0x0a

	// MlDsaHybridKeyBindDomain is the 25-byte ASCII domain prefix for bindHybridKey PoP digests.
	MlDsaHybridKeyBindDomain = "DIESIS_HYBRID_KEY_BIND_V1"

	// MlDsaHybridKeyRotateDomain is the 24-byte ASCII domain prefix for rotateHybridKey digests.
	MlDsaHybridKeyRotateDomain = "DIESIS_HYBRID_KEY_ROTATE"

	// Fixed gas schedule constants for the ML-DSA precompile.
	MlDsaGasVerify44               uint64 = 3_000
	MlDsaGasVerify65               uint64 = 4_500
	MlDsaGasVerify87               uint64 = 6_500
	MlDsaGasRegistrySload          uint64 = 2_100
	MlDsaGasRegistrySstore         uint64 = 20_000
	MlDsaGasRegisterKeyBase        uint64 = 40_000
	MlDsaGasRegisterKeyPerByte     uint64 = 625
	MlDsaGasRegisterKeyMismatchRev uint64 = 3_000
	MlDsaGasGetKey                 uint64 = 2_100
	MlDsaGasHasKey                 uint64 = 3_000
)

// MlDsaPrecompileAddress is the canonical address of the stateful ML-DSA precompile.
var MlDsaPrecompileAddress = MLDSA

// MlDsaKeySizes returns the exact FIPS 204 public key and signature lengths for level.
func MlDsaKeySizes(level uint8) (pubkeyLen int, sigLen int, err error) {
	switch level {
	case MlDsaLevel44:
		return MlDsa44PubkeyLen, MlDsa44SignatureLen, nil
	case MlDsaLevel65:
		return MlDsa65PubkeyLen, MlDsa65SignatureLen, nil
	case MlDsaLevel87:
		return MlDsa87PubkeyLen, MlDsa87SignatureLen, nil
	default:
		return 0, 0, fmt.Errorf("unsupported ML-DSA security level %d (expected 44, 65, or 87)", level)
	}
}

// MlDsaVerifySelector returns the 1-byte precompile selector for level.
func MlDsaVerifySelector(level uint8) (byte, error) {
	switch level {
	case MlDsaLevel44:
		return MlDsaSelVerify44, nil
	case MlDsaLevel65:
		return MlDsaSelVerify65, nil
	case MlDsaLevel87:
		return MlDsaSelVerify87, nil
	default:
		return 0, fmt.Errorf("unsupported ML-DSA security level %d (expected 44, 65, or 87)", level)
	}
}

// MlDsaVerifyGas returns the precompile verification gas cost for level.
func MlDsaVerifyGas(level uint8) (uint64, error) {
	switch level {
	case MlDsaLevel44:
		return MlDsaGasVerify44, nil
	case MlDsaLevel65:
		return MlDsaGasVerify65, nil
	case MlDsaLevel87:
		return MlDsaGasVerify87, nil
	default:
		return 0, fmt.Errorf("unsupported ML-DSA security level %d (expected 44, 65, or 87)", level)
	}
}

// DeriveMlDsaAddress derives the canonical 20-byte Diesis address from a raw
// FIPS 204 ML-DSA public key: keccak256(publicKey)[12:].
func DeriveMlDsaAddress(level uint8, publicKey []byte) (common.Address, error) {
	pkLen, _, err := MlDsaKeySizes(level)
	if err != nil {
		return common.Address{}, err
	}
	if len(publicKey) != pkLen {
		return common.Address{}, fmt.Errorf("invalid ML-DSA-%d public key length: expected %d, got %d", level, pkLen, len(publicKey))
	}
	digest := crypto.Keccak256(publicKey)
	return common.BytesToAddress(digest[12:]), nil
}

// HybridKeyBindDigest computes the Proof-of-Possession digest signed by an ML-DSA
// key when binding it to caller via bindHybridKey (0x07):
// keccak256("DIESIS_HYBRID_KEY_BIND_V1" || uint64_be(chainID) || caller[20]).
func HybridKeyBindDigest(chainID uint64, caller common.Address) common.Hash {
	buf := make([]byte, 0, len(MlDsaHybridKeyBindDomain)+8+common.AddressLength)
	buf = append(buf, MlDsaHybridKeyBindDomain...)
	var idBytes [8]byte
	binary.BigEndian.PutUint64(idBytes[:], chainID)
	buf = append(buf, idBytes[:]...)
	buf = append(buf, caller.Bytes()...)
	return crypto.Keccak256Hash(buf)
}

// EncodeMlDsaVerifyCalldata encodes calldata for precompile selectors 0x01/0x02/0x03:
// selector[1] || messageHash[32] || signature[sigLen] || publicKey[pkLen].
func EncodeMlDsaVerifyCalldata(level uint8, messageHash common.Hash, signature, publicKey []byte) ([]byte, error) {
	sel, err := MlDsaVerifySelector(level)
	if err != nil {
		return nil, err
	}
	pkLen, sigLen, err := MlDsaKeySizes(level)
	if err != nil {
		return nil, err
	}
	if len(signature) != sigLen {
		return nil, fmt.Errorf("invalid ML-DSA-%d signature length: expected %d, got %d", level, sigLen, len(signature))
	}
	if len(publicKey) != pkLen {
		return nil, fmt.Errorf("invalid ML-DSA-%d public key length: expected %d, got %d", level, pkLen, len(publicKey))
	}
	out := make([]byte, 0, 1+common.HashLength+sigLen+pkLen)
	out = append(out, sel)
	out = append(out, messageHash.Bytes()...)
	out = append(out, signature...)
	out = append(out, publicKey...)
	return out, nil
}

// EncodeMlDsaRegisterKeyCalldata encodes calldata for registerKey (0x04):
// 0x04 || level[1] || publicKey[pkLen].
func EncodeMlDsaRegisterKeyCalldata(level uint8, publicKey []byte) ([]byte, error) {
	pkLen, _, err := MlDsaKeySizes(level)
	if err != nil {
		return nil, err
	}
	if len(publicKey) != pkLen {
		return nil, fmt.Errorf("invalid ML-DSA-%d public key length: expected %d, got %d", level, pkLen, len(publicKey))
	}
	out := make([]byte, 0, 2+pkLen)
	out = append(out, MlDsaSelRegisterKey, level)
	out = append(out, publicKey...)
	return out, nil
}

// EncodeMlDsaGetKeyCalldata encodes calldata for getKey (0x05): 0x05 || account[20].
func EncodeMlDsaGetKeyCalldata(account common.Address) []byte {
	out := make([]byte, 1+common.AddressLength)
	out[0] = MlDsaSelGetKey
	copy(out[1:], account.Bytes())
	return out
}

// EncodeMlDsaHasKeyCalldata encodes calldata for hasKey (0x06): 0x06 || account[20].
func EncodeMlDsaHasKeyCalldata(account common.Address) []byte {
	out := make([]byte, 1+common.AddressLength)
	out[0] = MlDsaSelHasKey
	copy(out[1:], account.Bytes())
	return out
}

// EncodeMlDsaBindHybridKeyCalldata encodes calldata for bindHybridKey (0x07), which
// works once per account; after that only rotateHybridKey changes the key:
// 0x07 || level[1] || publicKey[pkLen] || signature[sigLen].
func EncodeMlDsaBindHybridKeyCalldata(level uint8, publicKey, signature []byte) ([]byte, error) {
	pkLen, sigLen, err := MlDsaKeySizes(level)
	if err != nil {
		return nil, err
	}
	if len(publicKey) != pkLen {
		return nil, fmt.Errorf("invalid ML-DSA-%d public key length: expected %d, got %d", level, pkLen, len(publicKey))
	}
	if len(signature) != sigLen {
		return nil, fmt.Errorf("invalid ML-DSA-%d signature length: expected %d, got %d", level, sigLen, len(signature))
	}
	out := make([]byte, 0, 2+pkLen+sigLen)
	out = append(out, MlDsaSelBindHybridKey, level)
	out = append(out, publicKey...)
	out = append(out, signature...)
	return out, nil
}

// EncodeMlDsaGetHybridKeyCalldata encodes calldata for getHybridKey (0x08): 0x08 || account[20].
func EncodeMlDsaGetHybridKeyCalldata(account common.Address) []byte {
	out := make([]byte, 1+common.AddressLength)
	out[0] = MlDsaSelGetHybridKey
	copy(out[1:], account.Bytes())
	return out
}

// HybridKeyRotation is the key change that the bound key and the new key both sign
// in rotateHybridKey (0x09).
type HybridKeyRotation struct {
	ChainID uint64
	// Caller is the account whose bound key changes; it must send the call.
	Caller common.Address
	// Rotations is the account's count from getHybridKeyRotations (0x0a) before this rotation.
	Rotations uint64
	// CurrentPublicKey is the key bound now, as getHybridKey (0x08) returns it.
	CurrentPublicKey []byte
	NewLevel         uint8
	NewPublicKey     []byte
}

// Digest computes keccak256("DIESIS_HYBRID_KEY_ROTATE" || uint64_be(chainID) || caller[20] ||
// uint64_be(rotations) || keccak256(currentPublicKey) || newLevel[1] || keccak256(newPublicKey)).
func (r HybridKeyRotation) Digest() (common.Hash, error) {
	switch len(r.CurrentPublicKey) {
	case MlDsa44PubkeyLen, MlDsa65PubkeyLen, MlDsa87PubkeyLen:
	default:
		return common.Hash{}, fmt.Errorf("current public key has %d bytes, which is no ML-DSA level", len(r.CurrentPublicKey))
	}
	pkLen, _, err := MlDsaKeySizes(r.NewLevel)
	if err != nil {
		return common.Hash{}, err
	}
	if len(r.NewPublicKey) != pkLen {
		return common.Hash{}, fmt.Errorf("invalid ML-DSA-%d public key length: expected %d, got %d", r.NewLevel, pkLen, len(r.NewPublicKey))
	}
	buf := []byte(MlDsaHybridKeyRotateDomain)
	buf = binary.BigEndian.AppendUint64(buf, r.ChainID)
	buf = append(buf, r.Caller.Bytes()...)
	buf = binary.BigEndian.AppendUint64(buf, r.Rotations)
	buf = append(buf, crypto.Keccak256(r.CurrentPublicKey)...)
	buf = append(buf, r.NewLevel)
	buf = append(buf, crypto.Keccak256(r.NewPublicKey)...)
	return crypto.Keccak256Hash(buf), nil
}

// EncodeMlDsaRotateHybridKeyCalldata encodes calldata for rotateHybridKey (0x09):
// 0x09 || newLevel[1] || newPublicKey[pkLen] || newSignature[sigLen] || approval.
// Both signatures cover HybridKeyRotation.Digest; approval is the bound key's.
func EncodeMlDsaRotateHybridKeyCalldata(newLevel uint8, newPublicKey, newSignature []byte, currentLevel uint8, approval []byte) ([]byte, error) {
	out, err := EncodeMlDsaBindHybridKeyCalldata(newLevel, newPublicKey, newSignature)
	if err != nil {
		return nil, err
	}
	_, approvalLen, err := MlDsaKeySizes(currentLevel)
	if err != nil {
		return nil, err
	}
	if len(approval) != approvalLen {
		return nil, fmt.Errorf("invalid ML-DSA-%d approval length: expected %d, got %d", currentLevel, approvalLen, len(approval))
	}
	out[0] = MlDsaSelRotateHybridKey
	return append(out, approval...), nil
}

// EncodeMlDsaGetHybridKeyRotationsCalldata encodes calldata for getHybridKeyRotations (0x0a):
// 0x0a || account[20]. The call returns the count as a uint256.
func EncodeMlDsaGetHybridKeyRotationsCalldata(account common.Address) []byte {
	out := make([]byte, 1+common.AddressLength)
	out[0] = MlDsaSelGetHybridKeyRotations
	copy(out[1:], account.Bytes())
	return out
}

// MlDsaGetKeyResult is the decoded return value of getKey (0x05) or getHybridKey (0x08).
type MlDsaGetKeyResult struct {
	Registered bool
	Level      uint8
	PublicKey  []byte
}

// DecodeMlDsaGetKeyResult strictly decodes the ABI-encoded (uint8 level, bytes pubkey)
// payload returned by the ML-DSA precompile getKey (0x05) or getHybridKey (0x08).
func DecodeMlDsaGetKeyResult(data []byte) (MlDsaGetKeyResult, error) {
	if len(data) < 96 || len(data)%32 != 0 {
		return MlDsaGetKeyResult{}, fmt.Errorf("invalid ML-DSA getKey result length: %d", len(data))
	}
	levelWord := new(big.Int).SetBytes(data[0:32])
	offsetWord := new(big.Int).SetBytes(data[32:64])
	lengthWord := new(big.Int).SetBytes(data[64:96])

	if offsetWord.Cmp(big.NewInt(64)) != 0 {
		return MlDsaGetKeyResult{}, fmt.Errorf("invalid ML-DSA getKey offset: %s", offsetWord.String())
	}
	if levelWord.Sign() == 0 {
		if lengthWord.Sign() != 0 || len(data) != 96 {
			return MlDsaGetKeyResult{}, errors.New("invalid empty ML-DSA getKey result")
		}
		return MlDsaGetKeyResult{Registered: false, Level: 0, PublicKey: nil}, nil
	}
	if !levelWord.IsUint64() || levelWord.Uint64() > 255 {
		return MlDsaGetKeyResult{}, fmt.Errorf("invalid ML-DSA getKey level: %s", levelWord.String())
	}
	level := uint8(levelWord.Uint64())
	expectedPkLen, _, err := MlDsaKeySizes(level)
	if err != nil {
		return MlDsaGetKeyResult{}, err
	}
	if !lengthWord.IsUint64() || int(lengthWord.Uint64()) != expectedPkLen {
		return MlDsaGetKeyResult{}, fmt.Errorf("invalid ML-DSA-%d pubkey length in getKey result: %s", level, lengthWord.String())
	}
	paddedLen := ((expectedPkLen + 31) / 32) * 32
	if len(data) != 96+paddedLen {
		return MlDsaGetKeyResult{}, fmt.Errorf("invalid ML-DSA-%d getKey total length: expected %d, got %d", level, 96+paddedLen, len(data))
	}
	for _, b := range data[96+expectedPkLen:] {
		if b != 0 {
			return MlDsaGetKeyResult{}, errors.New("invalid ML-DSA getKey result: non-zero trailing padding")
		}
	}
	pk := make([]byte, expectedPkLen)
	copy(pk, data[96:96+expectedPkLen])
	return MlDsaGetKeyResult{Registered: true, Level: level, PublicKey: pk}, nil
}

// DecodeMlDsaBoolResult strictly decodes a 32-byte ABI uint256 boolean (0 or 1)
// returned by verify (0x01-0x03) or hasKey (0x06).
func DecodeMlDsaBoolResult(data []byte) (bool, error) {
	if len(data) != 32 {
		return false, fmt.Errorf("invalid ML-DSA boolean result length: expected 32, got %d", len(data))
	}
	for _, b := range data[:31] {
		if b != 0 {
			return false, errors.New("invalid ML-DSA boolean result value: expected 0 or 1")
		}
	}
	switch data[31] {
	case 0:
		return false, nil
	case 1:
		return true, nil
	default:
		return false, fmt.Errorf("invalid ML-DSA boolean result value: %d", data[31])
	}
}

// TxMlDsa represents a Diesis EIP-2718 type 0x70 post-quantum transaction.
type TxMlDsa struct {
	ChainID              uint64
	Nonce                uint64
	MaxPriorityFeePerGas *big.Int
	MaxFeePerGas         *big.Int
	GasLimit             uint64
	To                   *common.Address // nil for contract creation
	Value                *big.Int
	Input                []byte
	AccessList           types.AccessList
	Sender               common.Address
	MlDsaLevel           uint8
	Pubkey               []byte // full pubkey on first tx, or empty for cached-key mode
	MlDsaSignature       []byte
}

type txMlDsaSigningFields struct {
	ChainID              uint64
	Nonce                uint64
	MaxPriorityFeePerGas *big.Int
	MaxFeePerGas         *big.Int
	GasLimit             uint64
	To                   []byte
	Value                *big.Int
	Input                []byte
	AccessList           types.AccessList
	Sender               common.Address
	MlDsaLevel           uint8
	Pubkey               []byte
}

type txMlDsaSignedFields struct {
	ChainID              uint64
	Nonce                uint64
	MaxPriorityFeePerGas *big.Int
	MaxFeePerGas         *big.Int
	GasLimit             uint64
	To                   []byte
	Value                *big.Int
	Input                []byte
	AccessList           types.AccessList
	Sender               common.Address
	MlDsaLevel           uint8
	Pubkey               []byte
	MlDsaSignature       []byte
}

func nonNegativeBigInt(v *big.Int, field string) (*big.Int, error) {
	if v == nil {
		return big.NewInt(0), nil
	}
	if v.Sign() < 0 {
		return nil, fmt.Errorf("TxMlDsa %s must be non-negative", field)
	}
	return v, nil
}

func (tx *TxMlDsa) validateBase() (toBytes []byte, tip, cap, val *big.Int, err error) {
	pkLen, _, err := MlDsaKeySizes(tx.MlDsaLevel)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if tx.Sender == (common.Address{}) {
		return nil, nil, nil, nil, errors.New("TxMlDsa sender must be non-zero")
	}
	if len(tx.Pubkey) != 0 {
		if len(tx.Pubkey) != pkLen {
			return nil, nil, nil, nil, fmt.Errorf("invalid ML-DSA-%d pubkey length: expected %d, got %d", tx.MlDsaLevel, pkLen, len(tx.Pubkey))
		}
		derived, err := DeriveMlDsaAddress(tx.MlDsaLevel, tx.Pubkey)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if derived != tx.Sender {
			return nil, nil, nil, nil, fmt.Errorf("TxMlDsa sender %s does not match derived pubkey address %s", tx.Sender.Hex(), derived.Hex())
		}
	}
	if tip, err = nonNegativeBigInt(tx.MaxPriorityFeePerGas, "maxPriorityFeePerGas"); err != nil {
		return nil, nil, nil, nil, err
	}
	if cap, err = nonNegativeBigInt(tx.MaxFeePerGas, "maxFeePerGas"); err != nil {
		return nil, nil, nil, nil, err
	}
	if val, err = nonNegativeBigInt(tx.Value, "value"); err != nil {
		return nil, nil, nil, nil, err
	}
	if tx.To != nil {
		toBytes = tx.To.Bytes()
	}
	return toBytes, tip, cap, val, nil
}

// SigningPayload encodes the EIP-2718 signing preimage: 0x70 || rlp([12 fields]).
func (tx *TxMlDsa) SigningPayload() ([]byte, error) {
	toBytes, tip, cap, val, err := tx.validateBase()
	if err != nil {
		return nil, err
	}
	al := tx.AccessList
	if al == nil {
		al = types.AccessList{}
	}
	fields := txMlDsaSigningFields{
		ChainID:              tx.ChainID,
		Nonce:                tx.Nonce,
		MaxPriorityFeePerGas: tip,
		MaxFeePerGas:         cap,
		GasLimit:             tx.GasLimit,
		To:                   toBytes,
		Value:                val,
		Input:                tx.Input,
		AccessList:           al,
		Sender:               tx.Sender,
		MlDsaLevel:           tx.MlDsaLevel,
		Pubkey:               tx.Pubkey,
	}
	var buf bytes.Buffer
	buf.WriteByte(MlDsaTxTypeID)
	if err := rlp.Encode(&buf, fields); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// SigningHash computes keccak256(0x70 || rlp([12 signing fields])).
func (tx *TxMlDsa) SigningHash() (common.Hash, error) {
	payload, err := tx.SigningPayload()
	if err != nil {
		return common.Hash{}, err
	}
	return crypto.Keccak256Hash(payload), nil
}

// EncodeSigned encodes the full EIP-2718 signed transaction: 0x70 || rlp([13 fields]).
func (tx *TxMlDsa) EncodeSigned() ([]byte, error) {
	toBytes, tip, cap, val, err := tx.validateBase()
	if err != nil {
		return nil, err
	}
	_, sigLen, err := MlDsaKeySizes(tx.MlDsaLevel)
	if err != nil {
		return nil, err
	}
	if len(tx.MlDsaSignature) != sigLen {
		return nil, fmt.Errorf("invalid ML-DSA-%d signature length: expected %d, got %d", tx.MlDsaLevel, sigLen, len(tx.MlDsaSignature))
	}
	al := tx.AccessList
	if al == nil {
		al = types.AccessList{}
	}
	fields := txMlDsaSignedFields{
		ChainID:              tx.ChainID,
		Nonce:                tx.Nonce,
		MaxPriorityFeePerGas: tip,
		MaxFeePerGas:         cap,
		GasLimit:             tx.GasLimit,
		To:                   toBytes,
		Value:                val,
		Input:                tx.Input,
		AccessList:           al,
		Sender:               tx.Sender,
		MlDsaLevel:           tx.MlDsaLevel,
		Pubkey:               tx.Pubkey,
		MlDsaSignature:       tx.MlDsaSignature,
	}
	var buf bytes.Buffer
	buf.WriteByte(MlDsaTxTypeID)
	if err := rlp.Encode(&buf, fields); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
