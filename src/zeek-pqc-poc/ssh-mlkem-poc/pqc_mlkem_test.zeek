@load base/protocols/ssh

event ssh2_ecc_key(c: connection, is_orig: bool, q: string)
	{
	if ( ! is_orig )
		{
		local kex = c$ssh?$kex_alg ? c$ssh$kex_alg : "unknown";
		
		print "---------------------------------------------------------";
		print "SSH ML-KEM SEMANTIC MISMATCH PoC";
		print "---------------------------------------------------------";
		print fmt("Negotiated KEX:  %s", kex);
		print fmt("Handshake Step:  Server KEX Response");
		print "";
		print fmt("OBSERVED Semantic: ECC Public Key (field 'q' in ssh2_ecc_key)");
		print fmt("EXPECTED Semantic: ML-KEM Ciphertext (per NIST FIPS 203)");
		print "";
		print fmt("Data Observed:   %d bytes", |q|);
		print fmt("Data Preview:    %s...", sub_bytes(q, 1, 32));
		
		if ( kex == "mlkem768x25519-sha256" && |q| > 1000 )
			{
			print "";
			print "RESULT: SEMANTIC MISIDENTIFICATION CONFIRMED";
			print "Reason: ML-KEM-768 server responses MUST be ciphertexts (1088 bytes),";
			print "        not ephemeral public keys.";
			}
		print "---------------------------------------------------------";
		}
	}
