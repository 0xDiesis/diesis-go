package diesis

import (
	"bytes"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

func TestHybridKeyRotationMatchesTheNode(t *testing.T) {
	rotation := HybridKeyRotation{
		ChainID:          1980,
		Caller:           common.BytesToAddress(bytes.Repeat([]byte{0x11}, 20)),
		Rotations:        2,
		CurrentPublicKey: bytes.Repeat([]byte{0xaa}, MlDsa65PubkeyLen),
		NewLevel:         MlDsaLevel87,
		NewPublicKey:     bytes.Repeat([]byte{0xbb}, MlDsa87PubkeyLen),
	}
	digest, err := rotation.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if want := common.HexToHash("0xe37a32966f5e0472d74cbe324e5ca7ffa7b5732731e70a5e7bcf538fd63c9aa2"); digest != want {
		t.Fatalf("digest %s, want %s", digest, want)
	}
	short := rotation
	short.CurrentPublicKey = short.CurrentPublicKey[1:]
	if _, err := short.Digest(); err == nil {
		t.Fatal("a truncated current key must be refused")
	}

	signature := make([]byte, MlDsa87SignatureLen)
	approval := make([]byte, MlDsa65SignatureLen)
	calldata, err := EncodeMlDsaRotateHybridKeyCalldata(MlDsaLevel87, rotation.NewPublicKey, signature, MlDsaLevel65, approval)
	if err != nil {
		t.Fatal(err)
	}
	if calldata[0] != 0x09 || calldata[1] != 87 || len(calldata) != 2+MlDsa87PubkeyLen+MlDsa87SignatureLen+MlDsa65SignatureLen {
		t.Fatal("unexpected rotateHybridKey calldata")
	}
	if _, err := EncodeMlDsaRotateHybridKeyCalldata(MlDsaLevel87, rotation.NewPublicKey, signature, MlDsaLevel87, approval); err == nil {
		t.Fatal("an approval of another level must be refused")
	}
	if got := EncodeMlDsaGetHybridKeyRotationsCalldata(rotation.Caller); got[0] != 0x0a || !bytes.Equal(got[1:], rotation.Caller.Bytes()) {
		t.Fatal("unexpected getHybridKeyRotations calldata")
	}
}
