package diesis_test

import (
	"bytes"
	"math/big"
	"testing"

	diesis "github.com/0xDiesis/diesis-go"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func TestLocalMlDsaSignerRoundtripAllLevels(t *testing.T) {
	to := common.HexToAddress("0x2222222222222222222222222222222222222222")
	for _, level := range []uint8{diesis.MlDsaLevel44, diesis.MlDsaLevel65, diesis.MlDsaLevel87} {
		var seed [32]byte
		for i := range seed {
			seed[i] = level
		}
		signer, err := diesis.GenerateMlDsaSigner(level, &seed)
		if err != nil {
			t.Fatalf("GenerateMlDsaSigner(%d): %v", level, err)
		}

		// Re-importing packed private key reproduces identical public key and address.
		reloaded, err := diesis.NewLocalMlDsaSigner(level, signer.PrivateKeyBytes())
		if err != nil {
			t.Fatalf("NewLocalMlDsaSigner(%d): %v", level, err)
		}
		if !bytes.Equal(reloaded.PublicKey(), signer.PublicKey()) || reloaded.Address() != signer.Address() {
			t.Fatalf("ML-DSA-%d private key reload mismatch", level)
		}

		digest := crypto.Keccak256Hash([]byte("diesis-go-ml-dsa"))
		sig, err := signer.SignDigest(digest)
		if err != nil {
			t.Fatalf("SignDigest(%d): %v", level, err)
		}
		ok, err := diesis.VerifyMlDsaSignature(level, signer.PublicKey(), digest, sig)
		if err != nil || !ok {
			t.Fatalf("VerifyMlDsaSignature(%d): ok=%v err=%v", level, ok, err)
		}
		wrong := crypto.Keccak256Hash([]byte("wrong"))
		ok, err = diesis.VerifyMlDsaSignature(level, signer.PublicKey(), wrong, sig)
		if err != nil || ok {
			t.Fatalf("expected invalid signature for tampered digest (level %d)", level)
		}

		// Sign type 0x70 transaction (inline pubkey).
		tx := &diesis.TxMlDsa{
			ChainID:              1980,
			Nonce:                0,
			MaxPriorityFeePerGas: big.NewInt(1_000_000_000),
			MaxFeePerGas:         big.NewInt(2_000_000_000),
			GasLimit:             100_000,
			To:                   &to,
			Value:                big.NewInt(1),
		}
		raw, sigHash, err := diesis.SignTxMlDsa(tx, signer, true)
		if err != nil {
			t.Fatalf("SignTxMlDsa(%d): %v", level, err)
		}
		if len(raw) == 0 || raw[0] != diesis.MlDsaTxTypeID {
			t.Fatalf("unexpected tx prefix for level %d", level)
		}
		ok, err = diesis.VerifyMlDsaSignature(level, signer.PublicKey(), sigHash, tx.MlDsaSignature)
		if err != nil || !ok {
			t.Fatalf("tx signature verification failed for level %d: ok=%v err=%v", level, ok, err)
		}
	}
}

func TestSignHybridKeyBindAndRotate(t *testing.T) {
	var seed1, seed2 [32]byte
	seed1[0] = 0x11
	seed2[0] = 0x22
	current, err := diesis.GenerateMlDsaSigner(diesis.MlDsaLevel65, &seed1)
	if err != nil {
		t.Fatal(err)
	}
	next, err := diesis.GenerateMlDsaSigner(diesis.MlDsaLevel87, &seed2)
	if err != nil {
		t.Fatal(err)
	}
	caller := common.HexToAddress("0x1111111111111111111111111111111111111111")

	digest, sig, calldata, err := diesis.SignHybridKeyBind(1980, caller, current)
	if err != nil {
		t.Fatalf("SignHybridKeyBind: %v", err)
	}
	if calldata[0] != diesis.MlDsaSelBindHybridKey || calldata[1] != diesis.MlDsaLevel65 {
		t.Fatalf("unexpected bindHybridKey header: %x", calldata[:2])
	}
	ok, err := diesis.VerifyMlDsaSignature(diesis.MlDsaLevel65, current.PublicKey(), digest, sig)
	if err != nil || !ok {
		t.Fatalf("bind signature did not verify: ok=%v err=%v", ok, err)
	}

	rotDigest, newSig, approval, rotCalldata, err := diesis.SignHybridKeyRotation(1980, caller, 0, current, next)
	if err != nil {
		t.Fatalf("SignHybridKeyRotation: %v", err)
	}
	if rotCalldata[0] != diesis.MlDsaSelRotateHybridKey || rotCalldata[1] != diesis.MlDsaLevel87 {
		t.Fatalf("unexpected rotateHybridKey header: %x", rotCalldata[:2])
	}
	ok1, err := diesis.VerifyMlDsaSignature(diesis.MlDsaLevel65, current.PublicKey(), rotDigest, approval)
	ok2, err2 := diesis.VerifyMlDsaSignature(diesis.MlDsaLevel87, next.PublicKey(), rotDigest, newSig)
	if err != nil || err2 != nil || !ok1 || !ok2 {
		t.Fatalf("rotation signatures did not verify: ok1=%v ok2=%v err=%v err2=%v", ok1, ok2, err, err2)
	}
}

func TestSlhDsaCalldataAndResultDecoding(t *testing.T) {
	if diesis.SlhDsaPrecompileAddress != common.HexToAddress("0x0000000000000000000000000000000000000301") {
		t.Fatalf("unexpected SLH-DSA address: %s", diesis.SlhDsaPrecompileAddress.Hex())
	}
	selectors := []byte{
		diesis.SlhDsaSelVerifySha2_128s,
		diesis.SlhDsaSelVerifySha2_128f,
		diesis.SlhDsaSelVerifyShake128s,
		diesis.SlhDsaSelVerifyShake128f,
		diesis.SlhDsaSelVerifySha2_192s,
		diesis.SlhDsaSelVerifyShake192s,
		diesis.SlhDsaSelVerifySha2_256s,
		diesis.SlhDsaSelVerifyShake256s,
	}
	msg := crypto.Keccak256Hash([]byte("slh-dsa-go"))
	for _, sel := range selectors {
		pkLen, sigLen, err := diesis.SlhDsaKeySizes(sel)
		if err != nil {
			t.Fatalf("SlhDsaKeySizes(0x%02x): %v", sel, err)
		}
		gas, err := diesis.SlhDsaVerifyGas(sel)
		if err != nil || gas == 0 {
			t.Fatalf("SlhDsaVerifyGas(0x%02x): gas=%d err=%v", sel, gas, err)
		}
		cd, err := diesis.EncodeSlhDsaVerifyCalldata(sel, msg, make([]byte, sigLen), make([]byte, pkLen))
		if err != nil {
			t.Fatalf("EncodeSlhDsaVerifyCalldata(0x%02x): %v", sel, err)
		}
		if len(cd) != 1+32+sigLen+pkLen || cd[0] != sel {
			t.Fatalf("unexpected SLH-DSA calldata length %d for 0x%02x", len(cd), sel)
		}
	}
	var one [32]byte
	one[31] = 1
	ok, err := diesis.DecodeSlhDsaVerifyResult(one[:])
	if err != nil || !ok {
		t.Fatalf("DecodeSlhDsaVerifyResult(1): ok=%v err=%v", ok, err)
	}
}
