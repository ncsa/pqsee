<?php
/**
 * Reports whether the visitor's own HTTPS connection uses post-quantum key exchange.
 * Adapted from tls-check.php of the PQC dashboard. Reads only mod_ssl variables of
 * this request, and never returns or logs addresses or session identifiers.
 *
 * kex: "pqc", "classical", or "unknown" when the server cannot tell.
 * cert_kind: the same for the signature of the certificate.
 * server_pqc: false when the server's TLS library has no post-quantum key exchange.
 */
header("Content-Type: application/json; charset=utf-8");
header("Cache-Control: no-store, max-age=0");

$get = fn($k) => isset($_SERVER[$k]) ? (string)$_SERVER[$k] : "";
$group = "";
foreach (["SSL_GROUP", "SSL_CURVE", "SSL_KEY_EXCHANGE", "SSL_TLS_GROUP"] as $k) {
    if ($get($k) !== "") { $group = $get($k); break; }
}
// OpenSSL added ML-KEM in version 3.5. An older one can only have agreed on a classical method.
$old = preg_match('~^OpenSSL/(\d+\.\d+)~', $get("SSL_VERSION_LIBRARY"), $m) === 1 && version_compare($m[1], "3.5", "<");

$kex = "unknown";
if ($get("SSL_PROTOCOL") !== "") {
    // Names of the PQSee catalog. A group that is not in it stays unknown.
    $known = require __DIR__ . "/tls-groups.php";
    $name = preg_replace("/[^a-z0-9]/", "", strtolower($group));
    if (isset($known["pqc"][$name]) || preg_match("/mlkem|kyber|sntrup/", $name) === 1) $kex = "pqc";
    elseif (isset($known["classical"][$name]) || $old) $kex = "classical";
}
// The name of the certificate's signature, or its OID where OpenSSL has no name for it.
$signature = $get("SSL_SERVER_A_SIG");
$known = require __DIR__ . "/certificate-signatures.php";
$keys = [preg_replace("/[^a-z0-9]/", "", strtolower($signature))];
if (preg_match("/^\d+(\.\d+)+$/", $signature) === 1) {
    // The OID itself, then the arcs above it.
    for ($keys = [$signature], $arc = $signature; ($dot = strrpos($arc, ".")) !== false;) $keys[] = ($arc = substr($arc, 0, $dot)) . ".*";
}
$cert = "unknown";
foreach ($keys as $key) {
    foreach (["pqc", "classical"] as $kind) {
        if (isset($known[$kind][$key])) { $cert = $kind; break 2; }
    }
}
if (preg_match("/^(id)?(hash)?(mldsa|slhdsa|falcon)/", $keys[0]) === 1) $cert = "pqc";

echo json_encode([
    "kex" => $kex,
    "group" => $group,
    "protocol" => $get("SSL_PROTOCOL"),
    "cipher" => $get("SSL_CIPHER"),
    "cert_sig" => $signature,
    "cert_kind" => $cert,
    "server_pqc" => $old && $kex !== "pqc" ? false : null,
], JSON_UNESCAPED_SLASHES);
