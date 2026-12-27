package ticket

import (
	"github.com/TheManticoreProject/Manticore/crypto/dcc"
	"github.com/TheManticoreProject/Manticore/crypto/dcc2"
	"github.com/TheManticoreProject/Manticore/crypto/gppp"
	mlm "github.com/TheManticoreProject/Manticore/crypto/lm"
	"github.com/TheManticoreProject/Manticore/crypto/nt"
)

// HashNTHex returns the NT hash (MD4 of UTF-16LE password) as lowercase hex.
func HashNTHex(password string) string { return nt.NTHashHex(password) }

// HashLMHex returns the LM hash as lowercase hex.
func HashLMHex(password string) string { return mlm.LMHashToHex(password) }

// HashDCCHex returns the MSCache v1 DCC hash as lowercase hex.
func HashDCCHex(username, password string) string {
	return dcc.DCCHashFromPasswordToHex(password, username)
}

// HashDCC2Hashcat returns the MSCache v2 hashcat string
// ($DCC2$rounds#username#hash).
func HashDCC2Hashcat(username, password string, rounds int) string {
	if rounds == 0 {
		rounds = 10240
	}
	return dcc2.DCC2Hash(username, password, rounds)
}

// GPPDecrypt decrypts a Group Policy Preferences cpassword.
func GPPDecrypt(cpassword string) (string, error) {
	return gppp.GPPPDecryptBase64(cpassword)
}
