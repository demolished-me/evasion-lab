package updatesign

const ReleasePublicKey = "df84a0170d77b081cfbaabd7a536ba7d6c209be041fb730fec70cb6fe68ae8fb"

func Message(tag, digest string) []byte {
	return []byte("evasion-update-v1\n" + tag + "\n" + digest)
}
