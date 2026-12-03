package diesis

import (
	"bytes"
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func TestMlDsaConstantsAndAddressDerivation(t *testing.T) {
	if MlDsaPrecompileAddress != common.HexToAddress("0x0000000000000000000000000000000000000300") {
		t.Fatalf("unexpected precompile address: %s", MlDsaPrecompileAddress.Hex())
	}
	pk65 := bytes.Repeat([]byte{0x42}, MlDsa65PubkeyLen)
	addr, err := DeriveMlDsaAddress(MlDsaLevel65, pk65)
	if err != nil {
		t.Fatalf("DeriveMlDsaAddress failed: %v", err)
	}
	want := common.BytesToAddress(crypto.Keccak256(pk65)[12:])
	if addr != want {
		t.Fatalf("derived address mismatch: got %s, want %s", addr.Hex(), want.Hex())
	}
	if _, err := DeriveMlDsaAddress(MlDsaLevel65, pk65[:100]); err == nil {
		t.Fatal("expected error for wrong public key length")
	}
	if _, err := DeriveMlDsaAddress(99, pk65); err == nil {
		t.Fatal("expected error for unsupported ML-DSA level")
	}
}

func TestHybridKeyBindDigestMatchesSpec(t *testing.T) {
	caller := common.HexToAddress("0x1111111111111111111111111111111111111111")
	got := HybridKeyBindDigest(1980, caller)

	preimage := make([]byte, 0, 53)
	preimage = append(preimage, []byte("DIESIS_HYBRID_KEY_BIND_V1")...)
	var id [8]byte
	binary.BigEndian.PutUint64(id[:], 1980)
	preimage = append(preimage, id[:]...)
	preimage = append(preimage, caller.Bytes()...)
	want := crypto.Keccak256Hash(preimage)

	if got != want {
		t.Fatalf("HybridKeyBindDigest mismatch: got %s, want %s", got.Hex(), want.Hex())
	}
}

func TestMlDsaPrecompileCalldataAndDecoding(t *testing.T) {
	pk44 := bytes.Repeat([]byte{0x11}, MlDsa44PubkeyLen)
	sig44 := bytes.Repeat([]byte{0x22}, MlDsa44SignatureLen)
	msg := common.HexToHash("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")

	verifyData, err := EncodeMlDsaVerifyCalldata(MlDsaLevel44, msg, sig44, pk44)
	if err != nil {
		t.Fatalf("EncodeMlDsaVerifyCalldata: %v", err)
	}
	if len(verifyData) != 1+32+MlDsa44SignatureLen+MlDsa44PubkeyLen || verifyData[0] != MlDsaSelVerify44 {
		t.Fatalf("unexpected verify calldata shape: len=%d sel=0x%x", len(verifyData), verifyData[0])
	}

	regData, err := EncodeMlDsaRegisterKeyCalldata(MlDsaLevel44, pk44)
	if err != nil {
		t.Fatalf("EncodeMlDsaRegisterKeyCalldata: %v", err)
	}
	if len(regData) != 2+MlDsa44PubkeyLen || regData[0] != MlDsaSelRegisterKey || regData[1] != MlDsaLevel44 {
		t.Fatalf("unexpected registerKey calldata shape")
	}

	bindData, err := EncodeMlDsaBindHybridKeyCalldata(MlDsaLevel44, pk44, sig44)
	if err != nil {
		t.Fatalf("EncodeMlDsaBindHybridKeyCalldata: %v", err)
	}
	if len(bindData) != 2+MlDsa44PubkeyLen+MlDsa44SignatureLen || bindData[0] != MlDsaSelBindHybridKey {
		t.Fatalf("unexpected bindHybridKey calldata shape")
	}

	// Build a canonical getKey ABI return payload for ML-DSA-44 (1312 bytes is 32-byte aligned).
	abiResp := make([]byte, 96+MlDsa44PubkeyLen)
	abiResp[31] = MlDsaLevel44
	abiResp[63] = 64
	binary.BigEndian.PutUint64(abiResp[88:96], MlDsa44PubkeyLen)
	copy(abiResp[96:], pk44)

	decoded, err := DecodeMlDsaGetKeyResult(abiResp)
	if err != nil {
		t.Fatalf("DecodeMlDsaGetKeyResult: %v", err)
	}
	if !decoded.Registered || decoded.Level != MlDsaLevel44 || !bytes.Equal(decoded.PublicKey, pk44) {
		t.Fatalf("unexpected decoded getKey result: %+v", decoded)
	}

	// Empty (unregistered) response.
	emptyResp := make([]byte, 96)
	emptyResp[63] = 64
	emptyDec, err := DecodeMlDsaGetKeyResult(emptyResp)
	if err != nil || emptyDec.Registered || emptyDec.Level != 0 {
		t.Fatalf("unexpected empty getKey decode: %+v err=%v", emptyDec, err)
	}

	// Bool decoding.
	trueWord := make([]byte, 32)
	trueWord[31] = 1
	if ok, err := DecodeMlDsaBoolResult(trueWord); err != nil || !ok {
		t.Fatalf("expected true bool decode, got ok=%v err=%v", ok, err)
	}
	badWord := make([]byte, 32)
	badWord[31] = 2
	if _, err := DecodeMlDsaBoolResult(badWord); err == nil {
		t.Fatal("expected error for non-boolean uint256 value 2")
	}
}

func TestTxMlDsaSigningHashAndSignedEncoding(t *testing.T) {
	pk65 := bytes.Repeat([]byte{0x55}, MlDsa65PubkeyLen)
	sig65 := bytes.Repeat([]byte{0x66}, MlDsa65SignatureLen)
	sender, err := DeriveMlDsaAddress(MlDsaLevel65, pk65)
	if err != nil {
		t.Fatalf("derive sender: %v", err)
	}
	to := common.HexToAddress("0x2222222222222222222222222222222222222222")
	tx := TxMlDsa{
		ChainID:              1980,
		Nonce:                0,
		MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
		MaxFeePerGas:         big.NewInt(2_000_000_000),
		GasLimit:             1_500_000,
		To:                   &to,
		Value:                big.NewInt(100),
		Input:                []byte{0xde, 0xad},
		Sender:               sender,
		MlDsaLevel:           MlDsaLevel65,
		Pubkey:               pk65,
		MlDsaSignature:       sig65,
	}

	signingPayload, err := tx.SigningPayload()
	if err != nil {
		t.Fatalf("SigningPayload: %v", err)
	}
	if signingPayload[0] != MlDsaTxTypeID {
		t.Fatalf("expected EIP-2718 prefix 0x70, got 0x%x", signingPayload[0])
	}
	hash, err := tx.SigningHash()
	if err != nil {
		t.Fatalf("SigningHash: %v", err)
	}
	if hash != crypto.Keccak256Hash(signingPayload) {
		t.Fatalf("SigningHash mismatch")
	}

	raw, err := tx.EncodeSigned()
	if err != nil {
		t.Fatalf("EncodeSigned: %v", err)
	}
	if raw[0] != MlDsaTxTypeID {
		t.Fatalf("expected EIP-2718 signed prefix 0x70, got 0x%x", raw[0])
	}

	// Sender mismatch with inline pubkey must fail closed.
	tx.Sender = to
	if _, err := tx.EncodeSigned(); err == nil {
		t.Fatal("expected error when inline pubkey does not derive declared sender")
	}

	// Cached-key mode (empty pubkey) succeeds for any non-zero sender.
	tx.Pubkey = nil
	if _, err := tx.EncodeSigned(); err != nil {
		t.Fatalf("cached-key EncodeSigned failed: %v", err)
	}
}
