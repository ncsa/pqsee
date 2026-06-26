@load base/protocols/ssl

event ssl_extension_signature_algorithm(c: connection, is_client: bool,
    signature_algorithms: signature_and_hashalgorithm_vec)
{
    if (!is_client) return;

    print "======================================================";
    print fmt("[PQC-PoC] TLS ClientHello signature_algorithms from %s:%s",
              c$id$orig_h, c$id$orig_p);
    print "------------------------------------------------------";
    print fmt("  %-10s  %-8s  %-30s  %-30s  %s",
              "Codepoint", "Hash", "Sig (Zeek lookup)", "Correct Label", "MISMATCH?");
    print "  ----------  --------  ------------------------------  ------------------------------  ---------";

    for (i in signature_algorithms) {
        local sa = signature_algorithms[i];
        local code = (sa$HashAlgorithm * 256) + sa$SignatureAlgorithm;
        local zeek_label = SSL::signature_algorithms[sa$SignatureAlgorithm];

        local correct: string;
        local mismatch: string;
        if      (code == 0x0904) { correct = "ML-DSA-44";       mismatch = (zeek_label != correct) ? "*** BUG ***" : "ok"; }
        else if (code == 0x0905) { correct = "ML-DSA-65";       mismatch = (zeek_label != correct) ? "*** BUG ***" : "ok"; }
        else if (code == 0x0906) { correct = "ML-DSA-87";       mismatch = (zeek_label != correct) ? "*** BUG ***" : "ok"; }
        else if (code == 0xFE61) { correct = "Falcon-512";      mismatch = "ok (unknown)"; }
        else if (code == 0xFE62) { correct = "Falcon-1024";     mismatch = "ok (unknown)"; }
        else if (code == 0x0804) { correct = "rsa_pss_sha256";  mismatch = (zeek_label == correct) ? "ok" : "BUG"; }
        else if (code == 0x0403) { correct = "ecdsa_sha256";    mismatch = "ok"; }
        else if (code == 0x0807) { correct = "ed25519";         mismatch = "ok"; }
        else                     { correct = fmt("?-0x%04x", code); mismatch = ""; }

        print fmt("  0x%04x      h=0x%02x   %-30s  %-30s  %s",
                  code, sa$HashAlgorithm, zeek_label, correct, mismatch);
    }
    print "======================================================";
}
